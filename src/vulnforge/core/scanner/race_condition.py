"""Motor de condiciones de carrera (aproximacion a "single-packet
attack"): dispara la MISMA solicitud N veces, sincronizando los hilos
con una `threading.Barrier` para que salgan lo mas simultaneo posible,
para exponer ventanas de carrera en logica de negocio (cupones de un
solo uso, limites de retiro/canje, etc.).

Honestidad sobre la tecnica: esto NO es el "single-packet attack" real
que usa Burp Turbo Intruder (un unico paquete TCP con varias
solicitudes HTTP/1.1 pipeleadas, para que el servidor las procese
practicamente al mismo tiempo sin la varianza de red de conexiones
separadas) - esta es una aproximacion mas simple con N conexiones
HTTP normales sincronizadas por una barrera en memoria, sujeta a mas
jitter de red. Sigue siendo util para exponer la mayoria de ventanas
de carrera reales, pero se documenta la diferencia en vez de afirmar
una tecnica que no es.

Nunca decide por si solo que hay una vulnerabilidad real: la
clasificacion de "posible condicion de carrera" es una heuristica
sobre la distribucion de respuestas (mas de una solicitud "parece
exitosa" para una operacion que en teoria deberia poder tener exito
una sola vez) - siempre requiere revision manual del estado real de
la aplicacion (saldo, stock, cupon ya usado) antes de confirmar.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import httpx

from vulnforge.core.scope_manager import ScopeManager

DEFAULT_CONCURRENCY = 20
DEFAULT_MAX_CAPTURED_BODY_BYTES = 2000


@dataclass
class RaceAttempt:
    index: int
    status_code: int | None
    response_length: int
    duration_ms: float
    body_preview: str = ""
    error: str = ""


@dataclass
class RaceConditionResult:
    attempts: list[RaceAttempt]
    distinct_success_bodies: int
    success_count: int
    suspected_race_condition: bool
    note: str


def _normalize_body(text: str) -> str:
    return " ".join(text.split())[:300]


def probe_race_condition(
    scope_manager: ScopeManager,
    method: str,
    url: str,
    headers: dict,
    body: str,
    concurrency: int = DEFAULT_CONCURRENCY,
    timeout_seconds: float = 15.0,
    verify_upstream_tls: bool = True,
    max_captured_body_bytes: int = DEFAULT_MAX_CAPTURED_BODY_BYTES,
) -> RaceConditionResult:
    decision = scope_manager.check(url)
    if not decision.allowed:
        return RaceConditionResult(
            attempts=[], distinct_success_bodies=0, success_count=0, suspected_race_condition=False,
            note=f"Fuera de alcance: {decision.reason}",
        )

    concurrency = max(2, concurrency)
    barrier = threading.Barrier(concurrency)
    attempts: list[RaceAttempt | None] = [None] * concurrency
    content = body.encode("utf-8") if body else None

    def _fire(index: int) -> None:
        try:
            with httpx.Client(
                verify=verify_upstream_tls, follow_redirects=False, timeout=timeout_seconds
            ) as client:
                try:
                    barrier.wait(timeout=timeout_seconds)
                except threading.BrokenBarrierError:
                    pass  # otro hilo tardo demasiado en conectar; seguimos igual, con mas jitter
                start = time.perf_counter()
                try:
                    response = client.request(method, url, headers=dict(headers or {}), content=content)
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    attempts[index] = RaceAttempt(
                        index=index, status_code=response.status_code, response_length=len(response.content),
                        duration_ms=duration_ms, body_preview=response.text[:max_captured_body_bytes],
                    )
                except httpx.HTTPError as exc:
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    attempts[index] = RaceAttempt(
                        index=index, status_code=None, response_length=0, duration_ms=duration_ms, error=str(exc),
                    )
        except Exception as exc:  # pragma: no cover - un hilo roto no debe tumbar a los demas
            attempts[index] = RaceAttempt(
                index=index, status_code=None, response_length=0, duration_ms=0.0, error=str(exc)
            )

    threads = [threading.Thread(target=_fire, args=(i,)) for i in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout_seconds + 5)

    final_attempts = [a for a in attempts if a is not None]
    success_attempts = [a for a in final_attempts if a.status_code is not None and 200 <= a.status_code < 300]
    distinct_bodies = {_normalize_body(a.body_preview) for a in success_attempts}

    suspected = len(success_attempts) >= 2 and len(distinct_bodies) == 1
    if suspected:
        note = (
            f"{len(success_attempts)} de {len(final_attempts)} solicitudes concurrentes devolvieron 2xx "
            f"con un cuerpo de respuesta equivalente. Si esta operacion deberia poder tener exito una "
            f"sola vez (canjear un cupon, aplicar un descuento, retirar saldo, usar un codigo de un "
            f"solo uso), esto es un indicio de condicion de carrera - CONFIRMAR revisando el estado "
            f"real de la aplicacion (saldo, stock, cupon ya marcado como usado) antes y despues de la "
            f"prueba, no alcanza con mirar los codigos de respuesta."
        )
    else:
        note = f"{len(success_attempts)} de {len(final_attempts)} solicitudes concurrentes devolvieron 2xx."

    return RaceConditionResult(
        attempts=final_attempts, distinct_success_bodies=len(distinct_bodies),
        success_count=len(success_attempts), suspected_race_condition=suspected, note=note,
    )
