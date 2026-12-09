"""Prueba de rate limiting / proteccion anti-fuerza-bruta: envia la
MISMA solicitud N veces seguidas (SECUENCIAL, no concurrente - a
diferencia de core.scanner.race_condition) y observa si el servidor
empieza a RECHAZAR los intentos a partir de cierto punto (codigo 429,
un mensaje de "demasiados intentos"/CAPTCHA/bloqueo temporal).

Heuristica, no una prueba exhaustiva: algunos sistemas limitan por
cuenta/IP con una ventana mas larga que la probada aca, o bloquean
silenciosamente del lado del servidor sin cambiar la respuesta HTTP
(soft-block invisible para un analisis black-box). El hallazgo que
genera (ausencia de limitacion visible) siempre queda en confianza
POTENTIAL - nunca "confirmado que no hay proteccion".
"""
from __future__ import annotations

import time
from dataclasses import dataclass

import httpx

from vulnforge.core.scope_manager import ScopeManager

DEFAULT_ATTEMPTS = 15
_RATE_LIMIT_STATUS_CODES = {429}
_RATE_LIMIT_TEXT_MARKERS = (
    "too many", "demasiados intentos", "rate limit", "try again later",
    "temporarily blocked", "captcha", "bloqueado temporalmente", "please wait",
)

# Soft-block por latencia: un servidor que sigue devolviendo 200 (sin
# ninguna senal explicita) pero cada intento tarda progresivamente mas
# para desalentar la fuerza bruta sin romper la UX - un patron real en
# produccion. Exige un minimo de intentos para tener granularidad
# suficiente, y dos umbrales a la vez (factor Y diferencia absoluta)
# para no confundirlo con variabilidad normal de red.
_MIN_ATTEMPTS_FOR_LATENCY_TREND = 6
_LATENCY_TREND_FACTOR = 2.0
_LATENCY_TREND_MIN_INCREASE_MS = 200.0


@dataclass
class BruteForceAttempt:
    index: int
    status_code: int | None
    duration_ms: float
    looked_throttled: bool
    error: str = ""


@dataclass
class BruteForceProbeResult:
    attempts: list[BruteForceAttempt]
    throttle_detected: bool
    note: str
    soft_block_suspected: bool = False


def _detect_latency_trend(attempts: list[BruteForceAttempt]) -> bool:
    """Compara el promedio de duracion del primer tercio de intentos
    EXITOSOS (con respuesta real, no error de red) contra el ultimo
    tercio. Un aumento sostenido sugiere un soft-block por latencia
    creciente, en vez de ruido de red puntual."""
    successful = [a for a in attempts if a.status_code is not None]
    if len(successful) < _MIN_ATTEMPTS_FOR_LATENCY_TREND:
        return False

    third = max(1, len(successful) // 3)
    first_slice = successful[:third]
    last_slice = successful[-third:]
    first_avg = sum(a.duration_ms for a in first_slice) / len(first_slice)
    last_avg = sum(a.duration_ms for a in last_slice) / len(last_slice)

    return last_avg >= first_avg * _LATENCY_TREND_FACTOR and (last_avg - first_avg) >= _LATENCY_TREND_MIN_INCREASE_MS


def probe_rate_limiting(
    scope_manager: ScopeManager,
    method: str,
    url: str,
    headers: dict,
    body: str,
    attempts: int = DEFAULT_ATTEMPTS,
    delay_seconds: float = 0.0,
    timeout_seconds: float = 15.0,
    verify_upstream_tls: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> BruteForceProbeResult:
    decision = scope_manager.check(url)
    if not decision.allowed:
        return BruteForceProbeResult(attempts=[], throttle_detected=False, note=f"Fuera de alcance: {decision.reason}")

    attempts = max(2, attempts)
    content = body.encode("utf-8") if body else None
    results: list[BruteForceAttempt] = []
    throttle_detected = False

    with httpx.Client(
        verify=verify_upstream_tls, follow_redirects=False, timeout=timeout_seconds, transport=transport
    ) as client:
        for i in range(attempts):
            start = time.perf_counter()
            try:
                response = client.request(method, url, headers=dict(headers or {}), content=content)
                duration_ms = (time.perf_counter() - start) * 1000.0
                text_lower = response.text.lower()
                looked_throttled = (
                    response.status_code in _RATE_LIMIT_STATUS_CODES
                    or any(marker in text_lower for marker in _RATE_LIMIT_TEXT_MARKERS)
                )
                results.append(
                    BruteForceAttempt(
                        index=i, status_code=response.status_code, duration_ms=duration_ms,
                        looked_throttled=looked_throttled,
                    )
                )
                if looked_throttled:
                    throttle_detected = True
            except httpx.HTTPError as exc:
                duration_ms = (time.perf_counter() - start) * 1000.0
                results.append(
                    BruteForceAttempt(
                        index=i, status_code=None, duration_ms=duration_ms, looked_throttled=False, error=str(exc)
                    )
                )
            if delay_seconds:
                time.sleep(delay_seconds)

    soft_block_suspected = _detect_latency_trend(results)

    if throttle_detected:
        note = (
            f"Se detecto una senal de limitacion (codigo 429, o un mensaje de 'demasiados intentos'/"
            f"CAPTCHA/bloqueo) entre los {len(results)} intentos consecutivos - el endpoint SI parece "
            "tener alguna proteccion anti-fuerza-bruta."
        )
    else:
        note = (
            f"Los {len(results)} intentos consecutivos devolvieron respuestas equivalentes, sin ninguna "
            "senal visible de limitacion (ni codigo 429, ni mensaje de bloqueo/CAPTCHA). Esto sugiere "
            "que el endpoint podria no tener rate limiting - no es concluyente: algunos sistemas "
            "bloquean silenciosamente del lado del servidor sin cambiar la respuesta HTTP, o limitan "
            "con una ventana mas larga que la probada aca."
        )

    if soft_block_suspected:
        note += (
            " Ademas, el tiempo de respuesta crecio de forma sostenida a lo largo de los intentos "
            "(no una sola solicitud lenta aislada) - posible soft-block por latencia creciente, un "
            "patron real para desalentar fuerza bruta sin devolver un codigo/mensaje explicito."
        )

    return BruteForceProbeResult(
        attempts=results, throttle_detected=throttle_detected, note=note, soft_block_suspected=soft_block_suspected,
    )
