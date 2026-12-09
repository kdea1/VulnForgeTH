"""Pruebas de la deteccion pasiva de marcadores de objetos serializados
(core.scanner.deserialization_analysis): firmas de Java (base64
rO0AB...) y PHP (serialize()), en cookies, URL y cuerpo de respuesta.
"""
from __future__ import annotations

import base64

from vulnforge.core.scanner.deserialization_analysis import check_insecure_deserialization_markers
from vulnforge.core.scanner.finding import PassiveExchange


def _real_java_serialized_b64(payload: str = "hola") -> str:
    """Construye una cabecera de serializacion Java real (no un string
    inventado): 0xAC 0xED 0x00 0x05, seguido de un objeto String real,
    codificado en base64 - para probar contra la firma AUTENTICA, no
    un mock que solo imita el prefijo de memoria."""
    import io
    import struct

    # Formato real de java.io.ObjectOutputStream para un String:
    # STREAM_MAGIC(2) STREAM_VERSION(2) TC_STRING(1) length(2) utf8 bytes
    buf = io.BytesIO()
    buf.write(b"\xac\xed\x00\x05")  # STREAM_MAGIC + STREAM_VERSION
    buf.write(b"\x74")  # TC_STRING
    encoded = payload.encode("utf-8")
    buf.write(struct.pack(">H", len(encoded)))
    buf.write(encoded)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _exchange(
    cookie: str = "", set_cookie: str = "", url: str = "http://objetivo.test/", body: str = ""
) -> PassiveExchange:
    return PassiveExchange(
        transaction_id=1, method="GET", url=url,
        request_headers={"Cookie": cookie} if cookie else {},
        response_headers={"Set-Cookie": set_cookie} if set_cookie else {},
        response_body=body, status_code=200,
    )


def test_detects_real_java_serialized_object_in_cookie():
    token = _real_java_serialized_b64("sessiondata")
    findings = check_insecure_deserialization_markers(_exchange(cookie=f"session={token}"))
    java_findings = [f for f in findings if f.rule_id == "java-serialized-object-marker"]
    assert len(java_findings) == 1
    assert java_findings[0].severity == "high"
    assert java_findings[0].confidence == "potential"


def test_detects_php_serialized_object_in_url():
    url = 'http://objetivo.test/perfil?data=O:4:"User":2:{s:4:"name";s:4:"juan";}'
    findings = check_insecure_deserialization_markers(_exchange(url=url))
    php_findings = [f for f in findings if f.rule_id == "php-serialized-object-marker"]
    assert len(php_findings) == 1
    assert php_findings[0].severity == "medium"


def test_detects_php_serialized_array_in_response_body():
    body = 'Config: a:2:{s:3:"foo";s:3:"bar";}'
    findings = check_insecure_deserialization_markers(_exchange(body=body))
    assert any(f.rule_id == "php-serialized-object-marker" for f in findings)


def test_detects_marker_in_set_cookie_response_header():
    token = _real_java_serialized_b64("sessiondata")
    findings = check_insecure_deserialization_markers(_exchange(set_cookie=f"auth={token}; Path=/"))
    assert any(f.rule_id == "java-serialized-object-marker" for f in findings)


def test_clean_transaction_produces_no_findings():
    findings = check_insecure_deserialization_markers(
        _exchange(cookie="session=abc123", body='{"hello": "world"}')
    )
    assert findings == []


def test_ordinary_base64_text_without_the_java_signature_is_not_flagged():
    # Un valor base64 cualquiera (no empieza con la firma rO0AB real)
    # no deberia dispararlo - evita falsos positivos con JWTs, tokens, etc.
    ordinary = base64.b64encode(b"esto no es un objeto serializado para nada").decode()
    findings = check_insecure_deserialization_markers(_exchange(cookie=f"token={ordinary}"))
    assert findings == []


def test_duplicate_marker_across_locations_is_reported_only_once():
    token = _real_java_serialized_b64("dup")
    findings = check_insecure_deserialization_markers(
        _exchange(cookie=f"a={token}", set_cookie=f"b={token}")
    )
    assert sum(1 for f in findings if f.rule_id == "java-serialized-object-marker") == 1
