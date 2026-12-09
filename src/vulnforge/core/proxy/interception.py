"""Controlador de interceptacion: decide que pausar y gestiona la cola.

Pausa tanto SOLICITUDES (antes de reenviarlas al servidor real) como
RESPUESTAS (antes de entregarlas al cliente) - cada una con su propio
interruptor maestro, pero compartiendo el mismo conjunto de reglas de
host/ruta/metodo: una regla que dice "esto es interesante" vale para
decidir si pausar en cualquiera de las dos etapas.

El servidor proxy maneja cada conexion en su propio hilo (threading, no
asyncio) para poder hacer E/S de sockets bloqueante de forma simple y
correcta (necesario para el upgrade TLS en CONNECT). Por eso el punto de
sincronizacion con la decision del usuario (tomada en el hilo de Qt) es
`threading.Event`, no `asyncio.Event`: cualquier hilo puede llamar
`event.set()` sin necesitar un event loop.
"""
from __future__ import annotations

import fnmatch
import itertools
import threading
import time
from dataclasses import dataclass, field

from vulnforge.core.models import InterceptRuleAction, ProxyInterceptRule

_id_counter = itertools.count(1)

STAGE_REQUEST = "request"
STAGE_RESPONSE = "response"


@dataclass
class PendingExchange:
    id: int
    stage: str  # STAGE_REQUEST | STAGE_RESPONSE
    method: str
    url: str
    headers: dict
    body: bytes
    status_code: int | None = None  # solo tiene sentido cuando stage == STAGE_RESPONSE
    created_at: float = field(default_factory=time.time)

    # Resultado de la decision del usuario, escrito por resolve():
    action: str = ""  # "forward" | "drop"
    edited_method: str | None = None
    edited_url: str | None = None
    edited_headers: dict | None = None
    edited_body: bytes | None = None
    edited_status_code: int | None = None  # solo se usa en stage == STAGE_RESPONSE

    # Interno: el hilo de la conexion espera en este evento hasta que la UI
    # llame a resolve(). No se expone a la UI.
    _event: threading.Event = field(default_factory=threading.Event, repr=False)


def rule_matches(rule: ProxyInterceptRule, method: str, host: str, path: str) -> bool:
    if not rule.enabled:
        return False
    if rule.method not in ("*", "", method.upper()):
        return False
    if not fnmatch.fnmatch(host.lower(), rule.host_pattern.lower()):
        return False
    if rule.path_prefix and not path.startswith(rule.path_prefix):
        return False
    return True


class InterceptionController:
    """Thread-safe: el proxy (un hilo por conexion) y la UI (hilo de Qt)
    lo comparten.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._pending: dict[int, PendingExchange] = {}
        self.master_enabled: bool = False
        self.master_enabled_response: bool = False
        self._rules: list[ProxyInterceptRule] = []

    def set_master_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.master_enabled = enabled

    def set_master_enabled_response(self, enabled: bool) -> None:
        with self._lock:
            self.master_enabled_response = enabled

    def set_rules(self, rules: list[ProxyInterceptRule]) -> None:
        with self._lock:
            self._rules = list(rules)

    def _should_intercept(self, method: str, host: str, path: str, master: bool) -> bool:
        with self._lock:
            rules = list(self._rules)
        ignore_hit = any(
            r.action == InterceptRuleAction.IGNORE and rule_matches(r, method, host, path)
            for r in rules
        )
        if ignore_hit:
            return False
        intercept_hit = any(
            r.action == InterceptRuleAction.INTERCEPT and rule_matches(r, method, host, path)
            for r in rules
        )
        return intercept_hit or master

    def should_intercept(self, method: str, host: str, path: str) -> bool:
        return self._should_intercept(method, host, path, self.master_enabled)

    def should_intercept_response(self, method: str, host: str, path: str) -> bool:
        return self._should_intercept(method, host, path, self.master_enabled_response)

    def maybe_intercept(
        self, method: str, url: str, host: str, path: str, headers: dict, body: bytes
    ) -> PendingExchange | None:
        """Llamado desde el hilo de la conexion proxy (bloqueante), ANTES
        de reenviar la solicitud al servidor real.

        Si corresponde pausar, crea un PendingExchange, lo publica para que
        la UI lo vea, y bloquea este hilo (no el de Qt) hasta que
        `resolve()` se llame. Devuelve None si no correspondia interceptar.
        """
        if not self.should_intercept(method, host, path):
            return None
        return self._pause(STAGE_REQUEST, method, url, headers, body, status_code=None)

    def maybe_intercept_response(
        self,
        method: str,
        url: str,
        host: str,
        path: str,
        status_code: int,
        headers: dict,
        body: bytes,
    ) -> PendingExchange | None:
        """Igual que `maybe_intercept`, pero DESPUES de recibir la
        respuesta del servidor real y ANTES de entregarsela al cliente.
        """
        if not self.should_intercept_response(method, host, path):
            return None
        return self._pause(STAGE_RESPONSE, method, url, headers, body, status_code=status_code)

    def _pause(
        self, stage: str, method: str, url: str, headers: dict, body: bytes, status_code: int | None
    ) -> PendingExchange:
        exchange = PendingExchange(
            id=next(_id_counter), stage=stage, method=method, url=url,
            headers=headers, body=body, status_code=status_code,
        )
        with self._lock:
            self._pending[exchange.id] = exchange

        exchange._event.wait()  # bloquea el hilo de la conexion, no la UI

        with self._lock:
            self._pending.pop(exchange.id, None)

        return exchange

    def list_pending(self) -> list[PendingExchange]:
        with self._lock:
            return sorted(self._pending.values(), key=lambda e: e.id)

    def resolve(
        self,
        exchange_id: int,
        action: str,
        edited_method: str | None = None,
        edited_url: str | None = None,
        edited_headers: dict | None = None,
        edited_body: bytes | None = None,
        edited_status_code: int | None = None,
    ) -> bool:
        """Llamado desde el hilo de Qt. Devuelve False si el id ya no existe
        (por ejemplo, el proxy se detuvo mientras el usuario decidia).
        """
        with self._lock:
            exchange = self._pending.get(exchange_id)
        if exchange is None:
            return False

        exchange.action = action
        exchange.edited_method = edited_method
        exchange.edited_url = edited_url
        exchange.edited_headers = edited_headers
        exchange.edited_body = edited_body
        exchange.edited_status_code = edited_status_code
        exchange._event.set()
        return True

    def release_all(self, action: str = "drop") -> None:
        """Libera todas las solicitudes pendientes (usado al detener el proxy)."""
        with self._lock:
            pending_ids = list(self._pending.keys())
        for pid in pending_ids:
            self.resolve(pid, action)


@dataclass
class PendingWsFrame:
    id: int
    connection_id: str
    direction: str  # client_to_server | server_to_client
    opcode_name: str
    payload: bytes
    created_at: float = field(default_factory=time.time)

    action: str = ""  # "forward" | "drop"
    edited_payload: bytes | None = None

    _event: threading.Event = field(default_factory=threading.Event, repr=False)


class WebSocketInterceptionController:
    """Pausa frames de DATOS (texto/binario) de WebSocket para que el
    analista los edite antes de relayarlos, igual que `InterceptionController`
    hace con HTTP. Deliberadamente NUNCA pausa frames de control (close/
    ping/pong, opcodes 0x8/0x9/0xA): pausar un "close" o un "pong"
    indefinidamente podria colgar la conexion de forma que ni el cliente
    ni el servidor esperan, y esos frames no tienen "contenido" util para
    editar de todos modos.
    """

    DATA_OPCODES = {0x0, 0x1, 0x2}  # continuation, text, binary

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: dict[int, PendingWsFrame] = {}
        self.master_enabled: bool = False

    def set_master_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.master_enabled = enabled

    def should_intercept(self, opcode: int) -> bool:
        with self._lock:
            return self.master_enabled and opcode in self.DATA_OPCODES

    def maybe_intercept(
        self, connection_id: str, direction: str, opcode: int, opcode_name: str, payload: bytes
    ) -> PendingWsFrame | None:
        if not self.should_intercept(opcode):
            return None
        frame = PendingWsFrame(
            id=next(_id_counter), connection_id=connection_id, direction=direction,
            opcode_name=opcode_name, payload=payload,
        )
        with self._lock:
            self._pending[frame.id] = frame
        frame._event.wait()
        with self._lock:
            self._pending.pop(frame.id, None)
        return frame

    def list_pending(self) -> list[PendingWsFrame]:
        with self._lock:
            return sorted(self._pending.values(), key=lambda f: f.id)

    def resolve(self, frame_id: int, action: str, edited_payload: bytes | None = None) -> bool:
        with self._lock:
            frame = self._pending.get(frame_id)
        if frame is None:
            return False
        frame.action = action
        frame.edited_payload = edited_payload
        frame._event.set()
        return True

    def release_all(self, action: str = "forward") -> None:
        with self._lock:
            pending_ids = list(self._pending.keys())
        for fid in pending_ids:
            self.resolve(fid, action)
