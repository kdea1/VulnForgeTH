"""Collaborator local (OOB - out of band): servidor DNS + HTTP minimo
que corre en esta maquina para confirmar interacciones fuera de banda
(SSRF ciego, XXE ciego, inyeccion de comandos que solo dispara un
`nslookup`/`curl` sin devolver nada en la respuesta HTTP directa).

HONESTIDAD SOBRE EL ALCANCE: esto NO es un reemplazo del Collaborator
publico de Burp (que tiene su propio dominio con IP publica real en
internet, alcanzable desde cualquier red). Este es un servidor LOCAL:
solo detecta una interaccion si el objetivo (o su resolver DNS) puede
efectivamente conectarse a ESTA maquina - un laboratorio local, una
VPN compartida, o una red interna donde el analista controla el DNS.
Util para los mismos casos que ya resuelve el SSRF/XXE "collaborator
casero" de scanner/active/rules.py, pero como herramienta MANUAL e
independiente: generar un payload, pegarlo en Repeater/Intruder/
donde sea, y ver las interacciones en un panel propio - igual que se
usa el cliente de Burp Collaborator en la practica diaria.
"""
from __future__ import annotations

import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.rrset

DEFAULT_HTTP_PORT = 0  # 0 = el sistema operativo elige un puerto libre
DEFAULT_DNS_PORT = 53
FALLBACK_DNS_PORT = 5353  # si el 53 esta ocupado o requiere privilegios


@dataclass
class Interaction:
    kind: str  # "http" | "dns"
    identifier: str
    detail: str
    source: str
    timestamp: float = field(default_factory=time.time)


class LocalCollaboratorServer:
    """Arranca (opcionalmente) un listener HTTP y uno DNS, ambos en esta
    maquina, y acumula cada interaccion recibida. `new_payload()` genera
    un identificador unico por prueba, para poder correlacionar
    multiples pruebas concurrentes sin que se mezclen sus resultados.
    """

    def __init__(self, bind_host: str = "0.0.0.0", answer_ip: str | None = None):
        self.bind_host = bind_host
        self.answer_ip = answer_ip or _default_answer_ip()
        self._interactions: list[Interaction] = []
        self._lock = threading.Lock()

        self._http_server: ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self.http_port: int | None = None

        self._dns_socket: socket.socket | None = None
        self._dns_thread: threading.Thread | None = None
        self._dns_stop_event = threading.Event()
        self.dns_port: int | None = None
        self.dns_error: str = ""

    # ------------------------------------------------------------------
    def new_payload(self) -> str:
        return secrets.token_hex(8)

    def record(self, interaction: Interaction) -> None:
        with self._lock:
            self._interactions.append(interaction)

    def list_interactions(self, identifier: str | None = None) -> list[Interaction]:
        with self._lock:
            items = list(self._interactions)
        if identifier is None:
            return items
        return [i for i in items if i.identifier == identifier]

    # --- HTTP ------------------------------------------------------------
    def start_http(self, port: int = DEFAULT_HTTP_PORT) -> None:
        if self._http_server is not None:
            return
        record = self.record

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _handle(self) -> None:
                identifier = self.path.strip("/").split("/")[0] if self.path.strip("/") else ""
                record(Interaction(
                    kind="http", identifier=identifier,
                    detail=f"{self.command} {self.path}", source=self.client_address[0],
                ))
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def do_HEAD(self) -> None:
                self._handle()

        server = ThreadingHTTPServer((self.bind_host, port), _Handler)
        self._http_server = server
        self.http_port = server.server_address[1]
        self._http_thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._http_thread.start()

    def stop_http(self) -> None:
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server = None
            self._http_thread = None
            self.http_port = None

    # --- DNS ---------------------------------------------------------------
    def start_dns(self, port: int = DEFAULT_DNS_PORT) -> None:
        """Intenta abrir el puerto pedido (53 por defecto); si falla
        (requiere privilegios de administrador, o ya esta en uso por el
        resolver del sistema), cae a un puerto alternativo sin privilegios
        y lo deja indicado en `dns_error`/`dns_port` para que la UI avise
        - nunca falla en silencio."""
        if self._dns_socket is not None:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.bind_host, port))
        except OSError as exc:
            self.dns_error = f"No se pudo usar el puerto {port} ({exc}); probando {FALLBACK_DNS_PORT}."
            try:
                sock.bind((self.bind_host, FALLBACK_DNS_PORT))
                port = FALLBACK_DNS_PORT
            except OSError as exc2:
                self.dns_error = f"No se pudo abrir ningun puerto DNS ({exc2}). El servidor DNS no arranco."
                sock.close()
                return
        sock.settimeout(1.0)
        self._dns_socket = sock
        self.dns_port = sock.getsockname()[1]  # el real asignado por el SO si se pidio puerto 0
        self._dns_stop_event.clear()
        self._dns_thread = threading.Thread(target=self._dns_loop, daemon=True)
        self._dns_thread.start()

    def _dns_loop(self) -> None:
        while not self._dns_stop_event.is_set():
            try:
                data, addr = self._dns_socket.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle_dns_query(data, addr)
            except Exception:  # pragma: no cover - un paquete malformado no debe tumbar el servidor
                continue

    def _handle_dns_query(self, data: bytes, addr: tuple) -> None:
        query = dns.message.from_wire(data)
        if not query.question:
            return
        qname = query.question[0].name
        qname_text = qname.to_text().rstrip(".")
        identifier = qname_text.split(".")[0] if qname_text else ""

        self.record(Interaction(
            kind="dns", identifier=identifier, detail=f"Consulta DNS: {qname_text}", source=addr[0],
        ))

        response = dns.message.make_response(query)
        response.flags |= 0x0400  # AA (respuesta autoritativa)
        try:
            rrset = dns.rrset.from_text(qname, 60, dns.rdataclass.IN, dns.rdatatype.A, self.answer_ip)
            response.answer.append(rrset)
        except Exception:  # pragma: no cover - si el tipo de consulta no es A, se responde sin respuesta
            pass
        try:
            self._dns_socket.sendto(response.to_wire(), addr)
        except OSError:
            pass

    def stop_dns(self) -> None:
        self._dns_stop_event.set()
        if self._dns_socket is not None:
            try:
                self._dns_socket.close()
            except OSError:
                pass
            self._dns_socket = None
        self.dns_port = None

    # ------------------------------------------------------------------
    def stop(self) -> None:
        self.stop_http()
        self.stop_dns()


def _default_answer_ip() -> str:
    """IP que el servidor DNS devuelve como respuesta A - por defecto la
    propia IP local de la maquina (la mas probable de ser alcanzable
    desde la red del laboratorio), con 127.0.0.1 como ultimo recurso."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
