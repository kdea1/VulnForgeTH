"""Servidor proxy HTTP/HTTPS con interceptacion (MITM TLS opcional).

Arquitectura: un hilo de "accept" acepta conexiones y lanza un hilo por
conexion que hace E/S bloqueante (sockets planos o TLS). Esto evita
bloquear la UI de Qt sin la complejidad de mezclar asyncio con upgrades
TLS a mitad de conexion. El costo es que no escala a miles de conexiones
concurrentes, lo cual es aceptable para una herramienta de auditoria
manual (no para servir trafico de produccion).

Todo lo que no sea CONNECT se trata como una solicitud HTTP normal
(absoluta o relativa+Host). El alcance (`ScopeManager`) se verifica justo
antes de reenviar al servidor real: si no esta permitido, se responde
403 al cliente y NUNCA se contacta al objetivo.
"""
from __future__ import annotations

import logging
import secrets
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit
from typing import Callable

import httpx

from vulnforge.core.proxy.certificate_authority import CertificateAuthority
from vulnforge.core.proxy.http_io import (
    BufferedSocketReader,
    ConnectionClosed,
    MalformedRequest,
    build_response_bytes,
    parse_request_head,
    read_body,
)
from vulnforge.core.proxy.interception import InterceptionController, WebSocketInterceptionController
from vulnforge.core.proxy.match_replace import MatchReplaceEngine
from vulnforge.core.proxy.websocket_proxy import (
    WebSocketUpstreamError,
    is_websocket_upgrade,
    perform_handshake_and_relay,
)
from vulnforge.core.scope_manager import ScopeManager

logger = logging.getLogger("vulnforge.proxy")

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024
DEFAULT_UPSTREAM_TIMEOUT = 30.0
HOP_BY_HOP_HEADERS = {"proxy-connection", "connection", "keep-alive", "transfer-encoding"}

# Limites del pool de conexiones reutilizadas hacia los servidores reales
# (ver ProxyServer._upstream_client): keep-alive alto porque un proyecto
# tipico concentra trafico en pocos hosts (el objetivo bajo prueba), asi
# que vale la pena mantener varias conexiones calientes por host en vez
# de volver a hacer el handshake TCP/TLS en cada solicitud.
_UPSTREAM_POOL_LIMITS = httpx.Limits(max_connections=200, max_keepalive_connections=100, keepalive_expiry=30.0)


@dataclass
class TransactionRecord:
    method: str
    url: str
    request_headers: dict
    request_body: str
    status_code: int | None
    response_headers: dict
    response_body: str
    response_size: int
    duration_ms: float
    error: str
    source: str = "proxy"


OnTransaction = Callable[[TransactionRecord], None]


@dataclass
class WebSocketMessageRecord:
    connection_id: str
    url: str
    direction: str  # client_to_server|server_to_client
    opcode: str
    payload_preview: str
    payload_size: int


OnWebSocketMessage = Callable[[WebSocketMessageRecord], None]


def _safe_decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


class ProxyServer:
    """Proxy HTTP/HTTPS interceptor para un unico proyecto/alcance."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        interception: InterceptionController,
        certificate_authority: CertificateAuthority,
        on_transaction: OnTransaction,
        host: str = "127.0.0.1",
        port: int = 8080,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        upstream_timeout: float = DEFAULT_UPSTREAM_TIMEOUT,
        verify_upstream_tls: bool = True,
        on_websocket_message: OnWebSocketMessage | None = None,
        match_replace: MatchReplaceEngine | None = None,
        ws_interception: WebSocketInterceptionController | None = None,
    ):
        self.scope_manager = scope_manager
        self.interception = interception
        self.match_replace = match_replace or MatchReplaceEngine()
        self.ws_interception = ws_interception or WebSocketInterceptionController()
        self.ca = certificate_authority
        self.on_transaction = on_transaction
        self.on_websocket_message = on_websocket_message
        self.host = host
        self.port = port
        self.max_body_bytes = max_body_bytes
        self.upstream_timeout = upstream_timeout
        self.verify_upstream_tls = verify_upstream_tls

        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        # Cliente HTTP compartido entre TODOS los hilos de conexion
        # (uno por conexion de cliente - ver _handle_connection), creado
        # al arrancar y cerrado al detener. httpx.Client es seguro para
        # hacer solicitudes concurrentes desde varios hilos (el pool de
        # conexiones que usa por debajo, httpcore, esta pensado para
        # eso); lo que NO se comparte entre hilos es la decision de
        # cuando cerrarlo, por eso vive en el ciclo de vida de
        # start()/stop(), no se crea uno por solicitud.
        self._upstream_client: httpx.Client | None = None

    @property
    def is_running(self) -> bool:
        return self._accept_thread is not None and self._accept_thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(128)
        sock.settimeout(1.0)
        self._server_sock = sock
        self._upstream_client = httpx.Client(
            verify=self.verify_upstream_tls, follow_redirects=False, timeout=self.upstream_timeout,
            limits=_UPSTREAM_POOL_LIMITS,
        )
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        logger.info("Proxy escuchando en %s:%s", self.host, self.port)

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=3)
        self._accept_thread = None
        self._server_sock = None
        if self._upstream_client is not None:
            self._upstream_client.close()
            self._upstream_client = None
        self.interception.release_all("drop")
        self.ws_interception.release_all("forward")
        logger.info("Proxy detenido.")

    # ------------------------------------------------------------------
    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                client_sock, _addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self._handle_connection, args=(client_sock,), daemon=True)
            thread.start()

    def _handle_connection(self, client_sock: socket.socket) -> None:
        client_sock.settimeout(60)
        try:
            reader = BufferedSocketReader(client_sock)
            while True:
                try:
                    method, target, _version, headers = parse_request_head(reader)
                except ConnectionClosed:
                    return

                if method == "CONNECT":
                    self._handle_connect(client_sock, target)
                    return  # la conexion TLS interna gestiona su propio cierre

                if not self._handle_plain_request(client_sock, reader, method, target, headers):
                    return
        except (ConnectionClosed, MalformedRequest, OSError):
            pass
        except Exception:  # pragma: no cover - red de seguridad para no tumbar el hilo
            logger.exception("Error inesperado manejando conexion del proxy.")
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _handle_connect(self, client_sock: socket.socket, target: str) -> None:
        # `target` es "host:puerto" (RFC 7231 CONNECT). Se conserva completo
        # como "authority" para reconstruir la URL upstream con el puerto
        # correcto; `host` (sin puerto) se usa solo para el certificado
        # hoja y el chequeo de alcance, que trabajan a nivel de hostname.
        host, _, port_str = target.partition(":")
        authority = target
        try:
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            return

        cert_path, key_path = self.ca.get_leaf_cert_paths(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ctx.load_cert_chain(str(cert_path), str(key_path))
            tls_sock = ctx.wrap_socket(client_sock, server_side=True)
        except ssl.SSLError:
            logger.debug("Fallo el handshake TLS MITM para host %s", host)
            return

        try:
            tls_sock.settimeout(60)
            reader = BufferedSocketReader(tls_sock)
            while True:
                try:
                    method, path_target, _version, headers = parse_request_head(reader)
                except ConnectionClosed:
                    return
                full_url = (
                    path_target
                    if path_target.startswith("http://") or path_target.startswith("https://")
                    else f"https://{authority}{path_target}"
                )
                if not self._process_request(tls_sock, reader, method, full_url, headers, host):
                    return
        except (ConnectionClosed, MalformedRequest, OSError):
            pass
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass

    def _handle_plain_request(
        self, sock: socket.socket, reader: BufferedSocketReader, method: str, target: str, headers: dict
    ) -> bool:
        if target.startswith("http://") or target.startswith("https://"):
            full_url = target
            host = urlsplit(target).hostname or ""
        else:
            host = headers.get("Host") or headers.get("host") or ""
            full_url = f"http://{host}{target}"
        return self._process_request(sock, reader, method, full_url, headers, host)

    def _process_request(
        self,
        sock: socket.socket,
        reader: BufferedSocketReader,
        method: str,
        full_url: str,
        headers: dict,
        host: str,
    ) -> bool:
        body = read_body(reader, headers, self.max_body_bytes)
        full_url, headers, body = self.match_replace.apply_request(host, full_url, dict(headers), body)
        path = urlsplit(full_url).path or "/"

        exchange = self.interception.maybe_intercept(method, full_url, host, path, dict(headers), body)
        if exchange is not None:
            if exchange.action == "drop":
                self._write_text_response(sock, 403, "Descartado en el proxy por el usuario.")
                self._report(
                    TransactionRecord(
                        method, full_url, headers, _safe_decode(body), None, {}, "", 0, 0.0,
                        "Descartado manualmente en el proxy.",
                    )
                )
                return self._should_keep_alive(headers)
            method = exchange.edited_method or method
            full_url = exchange.edited_url or full_url
            headers = exchange.edited_headers if exchange.edited_headers is not None else headers
            body = exchange.edited_body if exchange.edited_body is not None else body

        decision = self.scope_manager.check(full_url)
        if not decision.allowed:
            self._write_text_response(sock, 403, f"Bloqueado por alcance: {decision.reason}")
            self._report(
                TransactionRecord(
                    method, full_url, headers, _safe_decode(body), None, {}, "", 0, 0.0, decision.reason
                )
            )
            return self._should_keep_alive(headers)

        if is_websocket_upgrade(headers):
            return self._handle_websocket(sock, reader, method, full_url, headers, host)

        start = time.perf_counter()
        upstream_headers = {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP_HEADERS}
        try:
            response = self._upstream_client.request(
                method, full_url, headers=upstream_headers, content=body or None
            )
            duration_ms = (time.perf_counter() - start) * 1000.0
            raw_body = response.content[: self.max_body_bytes]

            resp_headers = dict(response.headers)
            for hop_header in ("transfer-encoding", "connection", "content-length"):
                resp_headers.pop(hop_header, None)
            resp_headers["Content-Length"] = str(len(raw_body))
            status_code = response.status_code

            resp_headers, raw_body = self.match_replace.apply_response(host, resp_headers, raw_body)
            resp_headers["Content-Length"] = str(len(raw_body))  # el reemplazo puede cambiar el tamano

            # Pausar la RESPUESTA (ya se contacto al servidor real; esto
            # solo decide que se le entrega al cliente), independiente del
            # interruptor de pausar la solicitud.
            response_exchange = self.interception.maybe_intercept_response(
                method, full_url, host, path, status_code, dict(resp_headers), raw_body
            )
            if response_exchange is not None:
                if response_exchange.action == "drop":
                    self._write_text_response(sock, 502, "Respuesta descartada en el proxy por el usuario.")
                    self._report(
                        TransactionRecord(
                            method, full_url, headers, _safe_decode(body), status_code, resp_headers,
                            _safe_decode(raw_body), len(raw_body), duration_ms,
                            "Respuesta descartada manualmente en el proxy.",
                        )
                    )
                    return self._should_keep_alive(headers)
                status_code = response_exchange.edited_status_code or status_code
                resp_headers = (
                    response_exchange.edited_headers if response_exchange.edited_headers is not None else resp_headers
                )
                raw_body = response_exchange.edited_body if response_exchange.edited_body is not None else raw_body
                resp_headers["Content-Length"] = str(len(raw_body))  # el cuerpo editado puede cambiar de tamano

            sock.sendall(
                build_response_bytes(status_code, response.reason_phrase or "OK", resp_headers, raw_body)
            )
            self._report(
                TransactionRecord(
                    method, full_url, headers, _safe_decode(body), status_code,
                    resp_headers, _safe_decode(raw_body), len(raw_body), duration_ms, "",
                )
            )
        except httpx.HTTPError as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            self._write_text_response(sock, 502, f"Error al contactar el objetivo: {exc}")
            self._report(
                TransactionRecord(
                    method, full_url, headers, _safe_decode(body), None, {}, "", 0, duration_ms, str(exc)
                )
            )

        return self._should_keep_alive(headers)

    def _handle_websocket(
        self, sock: socket.socket, reader: BufferedSocketReader, method: str, full_url: str, headers: dict, host: str
    ) -> bool:
        """Relevo transparente de una conexion WebSocket ya confirmada
        como permitida por el alcance (el chequeo ya se hizo en
        `_process_request` antes de llegar aqui). Consume la conexion
        TCP por completo: una vez que el relevo termina (el cliente o el
        servidor la cerraron), no hay nada mas que leer de `sock`, asi
        que siempre se devuelve False.
        """
        parts = urlsplit(full_url)
        use_tls = parts.scheme in ("https", "wss")
        port = parts.port or (443 if use_tls else 80)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        connection_id = secrets.token_hex(6)
        ws_url = full_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1)

        def _on_message(direction: str, opcode_name: str, preview: str, size: int) -> None:
            self._report_websocket(
                WebSocketMessageRecord(connection_id, ws_url, direction, opcode_name, preview, size)
            )

        try:
            perform_handshake_and_relay(
                sock, reader, method, path, headers, host, port, use_tls, _on_message,
                connection_id=connection_id, ws_interception=self.ws_interception,
            )
        except WebSocketUpstreamError as exc:
            self._write_text_response(sock, 502, f"No se pudo contactar el servidor WebSocket: {exc}")
        except OSError:
            pass
        return False

    def _report_websocket(self, record: WebSocketMessageRecord) -> None:
        if self.on_websocket_message is None:
            return
        try:
            self.on_websocket_message(record)
        except Exception:  # pragma: no cover
            logger.exception("Error registrando mensaje WebSocket del proxy.")

    def _report(self, record: TransactionRecord) -> None:
        try:
            self.on_transaction(record)
        except Exception:  # pragma: no cover
            logger.exception("Error registrando transaccion del proxy.")

    @staticmethod
    def _should_keep_alive(headers: dict) -> bool:
        connection = (headers.get("Connection") or headers.get("connection") or "").lower()
        return connection != "close"

    @staticmethod
    def _write_text_response(sock: socket.socket, status_code: int, message: str) -> None:
        body = message.encode("utf-8")
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Content-Length": str(len(body)),
            "Connection": "close",
        }
        try:
            sock.sendall(build_response_bytes(status_code, "VulnForge Proxy", headers, body))
        except OSError:
            pass
