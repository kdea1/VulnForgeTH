"""Prueba de manipulacion de parametros de logica de negocio: busca
campos de precio/monto o de cantidad en el cuerpo de una solicitud ya
capturada (ej. un carrito, un checkout, una transferencia) y reenvia la
MISMA solicitud con ese campo alterado (precio negativo, precio
irrisorio, cantidad negativa o cero) para ver si el servidor la acepta
igual (codigo 2xx) en lugar de recalcular el valor del lado del
servidor y rechazarla.

Heuristica, no una prueba exhaustiva: que el servidor responda 2xx NO
prueba por si solo que el valor manipulado se haya usado de verdad (el
total final podria recalcularse en otro paso, ej. al confirmar el
pago, fuera de esta solicitud) - el hallazgo que genera queda en
confianza POTENTIAL y requiere que el analista confirme el impacto real
(ej. revisando el monto final cobrado).

Dos controles para no confundir rechazos con aceptaciones:
- Linea base: antes de manipular nada se reenvia la solicitud ORIGINAL
  una vez (una solicitud EXTRA, sin modificar). Si esa ya no responde
  2xx (ej. sesion vencida), la prueba queda inconclusa en vez de
  reportar "el servidor rechazo todo". Ojo: contra un endpoint no
  idempotente (un checkout, una transferencia) esa linea base es una
  copia limpia de la operacion -por eso la UI la declara y pide
  confirmacion antes de correr la prueba.
- Rechazo dentro de un 2xx: muchas APIs contestan siempre 200 y ponen
  el error en el cuerpo (`{"success": false, "error": ...}`). Un 2xx
  con esas senales, que la linea base NO tenia, cuenta como rechazo.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode

import httpx

from vulnforge.core.scope_manager import ScopeManager

_PRICE_FIELD_RE_FRAGMENT = (
    "price|amount|total|subtotal|cost|fee|balance|discount|precio|monto|importe|saldo"
)
_QUANTITY_FIELD_RE_FRAGMENT = "quantity|qty|cantidad|units|unidades|count"

_PRICE_FIELD_RE = re.compile(rf"^.*({_PRICE_FIELD_RE_FRAGMENT}).*$", re.IGNORECASE)
_QUANTITY_FIELD_RE = re.compile(rf"^.*({_QUANTITY_FIELD_RE_FRAGMENT}).*$", re.IGNORECASE)
_NUMERIC_STRING_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

# Senales de que una respuesta 2xx en realidad rechazo la solicitud. Las
# claves "error"/"errors" solo cuentan si traen algo (no [], {}, null, ""
# y tampoco false/0, que son la convencion de EXITO "sin error", no de
# rechazo - antes un cuerpo de exito tipo {"error": false} se tomaba como
# rechazo).
_REJECTION_MARKERS_RE = re.compile(
    r'"(?:success|ok)"\s*:\s*false'
    r'|"status"\s*:\s*"(?:error|fail(?:ed|ure)?)"'
    r'|"errors?"\s*:\s*(?!\[\s*\]|\{\s*\}|null\b|""|false\b|0[\s,}])'
    r"|\binvalid\b|\binv[aá]lid[oa]s?\b|\bnot allowed\b|\brechazad[oa]s?\b"
    r"|\bmust be (?:positive|greater|at least)\b|\bdebe ser\b",
    re.IGNORECASE,
)
_MAX_BODY_SCAN = 20_000


def _rejection_markers(text: str) -> set[str]:
    """Conjunto de marcadores de rechazo (en minuscula) presentes en
    `text`. Se compara la respuesta MANIPULADA contra la LINEA BASE: solo
    cuenta como rechazo un marcador que la respuesta original (sin tocar)
    NO traia. Asi el "chrome" fijo del endpoint -una pagina que de por si
    menciona "invalid" en otra parte, un {"errors": []} de rutina- no
    desactiva la deteccion. Antes un unico marcador en la linea base la
    apagaba para TODOS los intentos (interruptor global), y entonces una
    manipulacion realmente rechazada se reportaba como aceptada."""
    return {m.group(0).lower() for m in _REJECTION_MARKERS_RE.finditer(text or "")}

MAX_CANDIDATES = 5


@dataclass
class TamperAttempt:
    field_path: str
    category: str  # "precio" | "cantidad"
    original_value: str
    tampered_value: str
    status_code: int | None
    accepted: bool
    error: str | None = None
    rejected_in_body: bool = False  # 2xx, pero con un error en el cuerpo


@dataclass
class BusinessLogicResult:
    ran: bool
    content_type: str | None
    candidates_found: int
    attempts: list[TamperAttempt] = field(default_factory=list)
    suspected_issues: list[TamperAttempt] = field(default_factory=list)
    note: str = ""
    baseline_status: int | None = None


def _as_number(value) -> tuple[float, bool] | None:
    """(valor, venia_como_string) si value es un numero o un string
    numerico ("50", "49.99"); None si no. Los formularios urlencoded
    siempre llegan como strings, y muchas APIs JSON mandan los montos
    como string para no perder precision."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value), False
    if isinstance(value, str) and _NUMERIC_STRING_RE.match(value.strip()):
        return float(value.strip()), True
    return None


def _find_candidates(value, path: str = "") -> list[tuple[str, str, float, bool]]:
    """Recorre un valor parseado (dict/list anidado) y devuelve
    (field_path, categoria, valor_numerico, venia_como_string) para cada
    hoja numerica cuyo nombre de campo matchea un patron de precio o
    cantidad."""
    results: list[tuple[str, str, float, bool]] = []
    if isinstance(value, dict):
        for key, sub in value.items():
            sub_path = f"{path}.{key}" if path else str(key)
            number = _as_number(sub)
            if number is not None:
                numeric, is_string = number
                if _PRICE_FIELD_RE.match(str(key)):
                    results.append((sub_path, "precio", numeric, is_string))
                elif _QUANTITY_FIELD_RE.match(str(key)):
                    results.append((sub_path, "cantidad", numeric, is_string))
            else:
                results.extend(_find_candidates(sub, sub_path))
    elif isinstance(value, list):
        for index, sub in enumerate(value):
            results.extend(_find_candidates(sub, f"{path}[{index}]"))
    return results


def _set_by_path(value, path: str, new_value):
    """Aplica new_value en la ubicacion indicada por path (el mismo
    formato que devuelve _find_candidates) dentro de una copia profunda
    de value, sin mutar el original."""
    import copy

    root = copy.deepcopy(value)
    tokens: list[str | int] = []
    for part in path.replace("]", "").split("."):
        for sub in part.split("["):
            if sub == "":
                continue
            tokens.append(int(sub) if sub.isdigit() else sub)

    node = root
    for token in tokens[:-1]:
        node = node[token]
    node[tokens[-1]] = new_value
    return root


def _tampered_values(category: str, original: float) -> list[str]:
    if category == "precio":
        variants = [0, 0.01]
        if original != 0:
            variants.append(-abs(original))
        return [str(v) for v in variants]
    # cantidad: ademas de negativa/cero, una cantidad fraccionaria cuando
    # la original es entera (comprar "media unidad" a mitad de precio).
    variants = [-1, 0]
    if float(original).is_integer():
        variants.append(0.5)
    return [str(v) for v in variants]


def _typed(tampered_str: str, as_string: bool):
    # Se respeta el tipo original: si el monto venia como "50" se manda
    # "0", no 0 - cambiar el tipo podria hacer que el servidor lo rechace
    # por formato y no por validacion de negocio (falso negativo).
    if as_string:
        return tampered_str
    return float(tampered_str) if "." in tampered_str else int(tampered_str)


def _serialize(body_kind: str, value) -> bytes:
    if body_kind == "json":
        return json.dumps(value).encode("utf-8")
    return urlencode(value).encode("utf-8")


def _send(client: httpx.Client, method: str, url: str, headers: dict, content: bytes):
    """(status_code, cuerpo_recortado, error)."""
    try:
        response = client.request(method, url, headers=dict(headers or {}), content=content)
        return response.status_code, response.text[:_MAX_BODY_SCAN], None
    except httpx.HTTPError as exc:
        return None, "", str(exc)


def probe_business_logic_tampering(
    scope_manager: ScopeManager,
    method: str,
    url: str,
    headers: dict,
    body: str,
    timeout_seconds: float = 15.0,
    verify_upstream_tls: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> BusinessLogicResult:
    decision = scope_manager.check(url)
    if not decision.allowed:
        return BusinessLogicResult(
            ran=False, content_type=None, candidates_found=0, note=f"Fuera de alcance: {decision.reason}",
        )

    content_type = ""
    for name, value in (headers or {}).items():
        if name.lower() == "content-type":
            content_type = value
            break

    parsed_body = None
    body_kind = None
    if body and "application/json" in content_type:
        try:
            parsed_body = json.loads(body)
            body_kind = "json"
        except (json.JSONDecodeError, TypeError):
            pass
    elif body and ("x-www-form-urlencoded" in content_type or not content_type):
        pairs = parse_qsl(body, keep_blank_values=True)
        if pairs:
            parsed_body = {k: v for k, v in pairs}
            body_kind = "form"

    if parsed_body is None:
        return BusinessLogicResult(
            ran=False, content_type=content_type or None, candidates_found=0,
            note=(
                "El cuerpo de la solicitud no es JSON ni form-urlencoded con campos reconocibles, o "
                "esta vacio - no hay nada que manipular aca."
            ),
        )

    raw_candidates = _find_candidates(parsed_body)[:MAX_CANDIDATES]
    if not raw_candidates:
        return BusinessLogicResult(
            ran=True, content_type=content_type or None, candidates_found=0,
            note=(
                "No se encontro ningun campo con nombre de precio/monto/cantidad reconocible "
                "(price, amount, total, discount, quantity, qty, precio, cantidad, ...) en el cuerpo."
            ),
        )

    attempts: list[TamperAttempt] = []
    with httpx.Client(
        verify=verify_upstream_tls, follow_redirects=False, timeout=timeout_seconds, transport=transport
    ) as client:
        baseline_status, baseline_text, baseline_error = _send(
            client, method, url, headers, _serialize(body_kind, parsed_body)
        )
        if baseline_status is None or not (200 <= baseline_status < 300):
            shown = baseline_status if baseline_status is not None else (baseline_error or "sin respuesta")
            return BusinessLogicResult(
                ran=False, content_type=content_type or None, candidates_found=len(raw_candidates),
                baseline_status=baseline_status,
                note=(
                    f"La solicitud ORIGINAL, sin manipular, ya no responde 2xx ({shown}): no se puede "
                    "distinguir un rechazo por validacion de un fallo general (ej. sesion vencida). "
                    "Prueba inconclusa - recaptura la solicitud y reintenta."
                ),
            )
        baseline_markers = _rejection_markers(baseline_text)

        for field_path, category, original_value, is_string in raw_candidates:
            for tampered_str in _tampered_values(category, original_value):
                try:
                    # field_path usa "." como separador de nivel (ver
                    # _find_candidates); si la clave JSON original tenia un
                    # "." literal (ej. "shipping.total" como una sola clave,
                    # no un objeto anidado), la reconstruccion no coincide
                    # con la estructura real - se descarta ese candidato en
                    # vez de tumbar toda la prueba con un KeyError/TypeError.
                    new_body = _set_by_path(parsed_body, field_path, _typed(tampered_str, is_string))
                except (KeyError, IndexError, TypeError):
                    continue
                status_code, response_text, error = _send(
                    client, method, url, headers, _serialize(body_kind, new_body)
                )
                is_2xx = status_code is not None and 200 <= status_code < 300
                # Rechazo dentro de un 2xx: la respuesta manipulada tiene
                # un marcador de rechazo que la linea base NO tenia (diff
                # por-respuesta, no un interruptor global).
                rejected_in_body = is_2xx and bool(_rejection_markers(response_text) - baseline_markers)
                attempts.append(
                    TamperAttempt(
                        field_path=field_path, category=category, original_value=str(original_value),
                        tampered_value=tampered_str, status_code=status_code,
                        accepted=is_2xx and not rejected_in_body, error=error,
                        rejected_in_body=rejected_in_body,
                    )
                )

    suspected_issues = [a for a in attempts if a.accepted]
    rejected_in_body_count = sum(1 for a in attempts if a.rejected_in_body)
    if suspected_issues:
        fields_desc = ", ".join(sorted({a.field_path for a in suspected_issues}))
        note = (
            f"El servidor acepto {len(suspected_issues)} de {len(attempts)} variantes manipuladas "
            f"(campos: {fields_desc}). Confirma manualmente el impacto real (ej. el monto final cobrado o "
            "la cantidad descontada de stock) antes de reportar - una respuesta 2xx no prueba que el valor "
            "manipulado se haya usado de verdad."
        )
    else:
        extra = (
            f" ({rejected_in_body_count} respondieron 2xx pero con un error en el cuerpo)"
            if rejected_in_body_count
            else ""
        )
        note = (
            f"El servidor rechazo las {len(attempts)} variantes manipuladas probadas{extra} - sin indicios "
            "de que este endpoint confie en estos campos sin validarlos."
        )

    return BusinessLogicResult(
        ran=True, content_type=content_type or None, candidates_found=len(raw_candidates),
        attempts=attempts, suspected_issues=suspected_issues, note=note, baseline_status=baseline_status,
    )
