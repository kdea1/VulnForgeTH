"""Cliente HTTP asincrono con controles de seguridad obligatorios.

Toda solicitud pasa primero por ScopeManager.assert_allowed(). El cliente
tambien aplica limites de tamano de respuesta y de tiempo de espera, y
nunca sigue redirecciones automaticamente (las redirecciones tambien deben
pasar por el chequeo de alcance, por lo que se gestionan manualmente en
fases posteriores del proxy/crawler).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import httpx

from vulnforge.core.scope_manager import ScopeManager, ScopeViolation

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB

# Encabezados que nunca deben quedar en texto plano en logs/evidencias.
SENSITIVE_HEADER_NAMES = {"authorization", "cookie", "set-cookie", "x-api-key"}


def redact_headers(headers: dict) -> dict:
    redacted = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADER_NAMES:
            redacted[key] = "***REDACTED***"
        else:
            redacted[key] = value
    return redacted


@dataclass
class HttpResult:
    method: str
    url: str
    request_headers: dict
    request_body: str
    status_code: int | None = None
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    response_size: int = 0
    duration_ms: float = 0.0
    error: str = ""


class VulnForgeHttpClient:
    """Envoltura asincrona de httpx con validacion de alcance obligatoria."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        verify_tls: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.scope_manager = scope_manager
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.verify_tls = verify_tls
        # `transport` permite inyectar un httpx.MockTransport en las pruebas
        # automatizadas sin golpear la red real.
        self.transport = transport

    async def send(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        body: str | bytes | None = None,
    ) -> HttpResult:
        headers = headers or {}

        # 1) Control de alcance obligatorio - no se puede omitir.
        self.scope_manager.assert_allowed(url)

        result = HttpResult(
            method=method.upper(),
            url=url,
            request_headers=dict(headers),
            request_body=body if isinstance(body, str) else (body or b"").decode("utf-8", "replace"),
        )

        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                verify=self.verify_tls,
                follow_redirects=False,  # las redirecciones se validan por alcance, no se siguen a ciegas
                timeout=self.timeout_seconds,
                transport=self.transport,
            ) as client:
                response = await client.request(method, url, headers=headers, content=body)
                raw = response.content[: self.max_response_bytes]
                result.status_code = response.status_code
                result.response_headers = dict(response.headers)
                result.response_body = raw.decode("utf-8", errors="replace")
                result.response_size = len(response.content)
        except ScopeViolation:
            raise
        except httpx.TimeoutException:
            result.error = f"Tiempo de espera agotado tras {self.timeout_seconds}s."
        except httpx.HTTPError as exc:
            result.error = f"Error HTTP: {exc}"
        finally:
            result.duration_ms = (time.perf_counter() - start) * 1000.0

        return result
