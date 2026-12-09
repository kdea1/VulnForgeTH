"""Motor Intruder: ejecuta un ataque de parametros (sniper/pitchfork/
cluster_bomb) sobre una solicitud base.

Controles de seguridad obligatorios (seccion 6/16/22 de la
especificacion), impuestos por el motor y no por el operador:
  - Ninguna solicitud sale sin pasar por `ScopeManager.check()`.
  - `max_total_requests` es un limite DURO: cluster_bomb puede generar
    combinaciones que crecen muy rapido, y este limite se aplica antes
    de enviar nada, sin importar cuantas combinaciones se hayan pedido.
  - `concurrency` limita cuantas solicitudes estan en vuelo a la vez.
  - `requests_per_second` (opcional) limita la velocidad global.
  - `stop()` cancela de inmediato: las solicitudes ya en vuelo se dejan
    terminar, pero no se envia ninguna nueva.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

import httpx

from vulnforge.core.intruder.attack_generator import IntruderPosition, generate_attack
from vulnforge.core.scanner.active.injection_points import apply_payload
from vulnforge.core.scope_manager import ScopeManager

DEFAULT_MAX_TOTAL_REQUESTS = 500
DEFAULT_MAX_CAPTURED_BODY_BYTES = 5000


@dataclass
class IntruderConfig:
    attack_mode: str = "sniper"
    concurrency: int = 5
    timeout_seconds: float = 15.0
    max_total_requests: int = DEFAULT_MAX_TOTAL_REQUESTS
    requests_per_second: float | None = None
    max_captured_body_bytes: int = DEFAULT_MAX_CAPTURED_BODY_BYTES
    verify_upstream_tls: bool = True
    # Grep Match (como el de Burp): terminos a buscar en el cuerpo
    # COMPLETO de cada respuesta (nunca solo el preview truncado), para
    # el caso donde codigo/tamano/tiempo no alcanzan para distinguir el
    # resultado interesante - el clasico ataque de fuerza bruta de login
    # donde la app devuelve el mismo 200 y un tamano casi identico tanto
    # para credenciales validas como invalidas, y la unica diferencia
    # real es una palabra en el cuerpo ("Bienvenido" vs "Credenciales
    # invalidas"). Coincide si CUALQUIERA de los terminos aparece.
    grep_match_terms: tuple[str, ...] = ()


@dataclass
class IntruderResult:
    index: int
    values: dict
    status_code: int | None
    response_length: int
    duration_ms: float
    response_body_preview: str = ""
    error: str = ""
    grep_matched: bool = False


OnResult = Callable[[IntruderResult], None]
OnFinished = Callable[[int, int], None]  # (solicitudes_enviadas, total_estimado)


class IntruderEngine:
    def __init__(self, scope_manager: ScopeManager, config: IntruderConfig | None = None):
        self.scope_manager = scope_manager
        self.config = config or IntruderConfig()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.requests_sent = 0

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(
        self,
        method: str,
        url: str,
        headers: dict,
        body: str,
        positions: list[IntruderPosition],
        on_result: OnResult,
        on_finished: OnFinished | None = None,
    ) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self.requests_sent = 0
        self._thread = threading.Thread(
            target=self._run,
            args=(method, url, headers, body, positions, on_result, on_finished),
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None

    # ------------------------------------------------------------------
    def _run(self, method, url, headers, body, positions, on_result, on_finished) -> None:
        try:
            combos = list(generate_attack(positions, self.config.attack_mode))
        except ValueError:
            combos = []

        estimated_total = len(combos)
        combos = combos[: self.config.max_total_requests]  # presupuesto duro

        rate_lock = threading.Lock()
        last_send_time = [0.0]

        with httpx.Client(
            verify=self.config.verify_upstream_tls, follow_redirects=False, timeout=self.config.timeout_seconds
        ) as client:

            def send_one(index: int, values: dict) -> IntruderResult | None:
                if self._stop_event.is_set():
                    return None

                if self.config.requests_per_second:
                    with rate_lock:
                        min_interval = 1.0 / self.config.requests_per_second
                        wait = min_interval - (time.time() - last_send_time[0])
                        if wait > 0:
                            time.sleep(wait)
                        last_send_time[0] = time.time()

                mutated_url, mutated_headers, mutated_body = url, dict(headers or {}), body
                for position in positions:
                    payload = values.get(position.point_name)
                    if payload is None:
                        continue
                    mutated_url, mutated_headers, mutated_body = apply_payload(
                        mutated_url, mutated_headers, mutated_body, position.injection_point, payload
                    )

                decision = self.scope_manager.check(mutated_url)
                if not decision.allowed:
                    return IntruderResult(
                        index=index, values=values, status_code=None, response_length=0,
                        duration_ms=0.0, error=f"Fuera de alcance: {decision.reason}",
                    )

                start = time.perf_counter()
                try:
                    content = mutated_body.encode("utf-8") if mutated_body else None
                    response = client.request(method, mutated_url, headers=mutated_headers, content=content)
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    full_text = response.text
                    preview = full_text[: self.config.max_captured_body_bytes]
                    grep_matched = bool(self.config.grep_match_terms) and any(
                        term in full_text for term in self.config.grep_match_terms
                    )
                    return IntruderResult(
                        index=index, values=values, status_code=response.status_code,
                        response_length=len(response.content), duration_ms=duration_ms,
                        response_body_preview=preview, grep_matched=grep_matched,
                    )
                except httpx.HTTPError as exc:
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    return IntruderResult(
                        index=index, values=values, status_code=None, response_length=0,
                        duration_ms=duration_ms, error=str(exc),
                    )

            with ThreadPoolExecutor(max_workers=max(1, self.config.concurrency)) as executor:
                futures = [executor.submit(send_one, i, values) for i, values in enumerate(combos)]
                for future in as_completed(futures):
                    if self._stop_event.is_set():
                        continue
                    result = future.result()
                    if result is not None:
                        self.requests_sent += 1
                        try:
                            on_result(result)
                        except Exception:  # pragma: no cover - no tumbar el motor por un callback roto
                            pass

        if on_finished is not None:
            try:
                on_finished(self.requests_sent, estimated_total)
            except Exception:  # pragma: no cover
                pass
