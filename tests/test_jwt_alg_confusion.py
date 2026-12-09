"""Pruebas de la prueba de JWT Algorithm Confusion (RS256 -> HS256),
tanto a nivel unitario (forjado del token) como de integracion contra
un servidor de laboratorio real: un validador vulnerable que acepta
HS256 verificando con la clave publica RSA como secreto, y uno seguro
que fija explicitamente RS256 como unico algoritmo permitido."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from vulnforge.core.models import ScopeRule, ScopeRuleType
from vulnforge.core.scanner.jwt_alg_confusion import forge_hs256_token, probe_jwt_alg_confusion
from vulnforge.core.scope_manager import ScopeManager


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


@pytest.fixture(scope="module")
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_pem


def _build_real_rs256_token(private_key, payload: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def _verify_rs256(public_pem: bytes, token: str) -> bool:
    header_b64, payload_b64, signature_b64 = token.split(".")
    public_key = serialization.load_pem_public_key(public_pem)
    try:
        public_key.verify(
            _b64url_decode(signature_b64), f"{header_b64}.{payload_b64}".encode("ascii"),
            padding.PKCS1v15(), hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def _verify_hs256_with_public_key_bytes(public_pem: bytes, token: str) -> bool:
    header_b64, payload_b64, signature_b64 = token.split(".")
    expected = hmac.new(public_pem, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
    return hmac.compare_digest(expected, _b64url_decode(signature_b64))


def test_forge_hs256_token_rejects_non_rsa_tokens():
    hs256_token = f"{_b64url_encode(b'{\"alg\":\"HS256\"}')}.{_b64url_encode(b'{}')}.{_b64url_encode(b'sig')}"
    assert forge_hs256_token(hs256_token, b"any-public-key") is None


def test_forge_hs256_token_produces_a_token_that_an_hmac_check_accepts(rsa_keypair):
    private_key, public_pem = rsa_keypair
    real_token = _build_real_rs256_token(private_key, {"sub": "juan", "role": "user"})
    forged = forge_hs256_token(real_token, public_pem)
    assert forged is not None
    header = json.loads(_b64url_decode(forged.split(".")[0]))
    assert header["alg"] == "HS256"
    assert _verify_hs256_with_public_key_bytes(public_pem, forged) is True


class _VulnerableHandler(BaseHTTPRequestHandler):
    public_pem: bytes = b""

    def log_message(self, *_args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "").strip()
        parts = token.split(".")
        if len(parts) != 3:
            self._respond(401, b"no token")
            return
        header = json.loads(_b64url_decode(parts[0]))
        alg = header.get("alg")
        if alg == "RS256" and _verify_rs256(self.public_pem, token):
            self._respond(200, b"bienvenido (RS256)")
            return
        if alg == "HS256" and _verify_hs256_with_public_key_bytes(self.public_pem, token):
            self._respond(200, b"bienvenido (HS256 confundido con clave publica)")
            return
        self._respond(401, b"firma invalida")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _SafeHandler(BaseHTTPRequestHandler):
    public_pem: bytes = b""

    def log_message(self, *_args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "").strip()
        parts = token.split(".")
        if len(parts) != 3:
            self._respond(401, b"no token")
            return
        header = json.loads(_b64url_decode(parts[0]))
        # Fija RS256 como UNICO algoritmo permitido, sin importar lo que declare el token.
        if header.get("alg") == "RS256" and _verify_rs256(self.public_pem, token):
            self._respond(200, b"bienvenido (RS256)")
            return
        self._respond(401, b"firma invalida o algoritmo no permitido")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start(handler_cls, public_pem: bytes):
    handler_cls.public_pem = public_pem
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


@pytest.fixture
def vulnerable_server(rsa_keypair):
    _, public_pem = rsa_keypair
    server = _start(_VulnerableHandler, public_pem)
    yield server
    server.shutdown()


@pytest.fixture
def safe_server(rsa_keypair):
    _, public_pem = rsa_keypair
    server = _start(_SafeHandler, public_pem)
    yield server
    server.shutdown()


def _scope_manager() -> ScopeManager:
    rule = ScopeRule(host_pattern="127.0.0.1", rule_type=ScopeRuleType.ALLOW)
    return ScopeManager(rules=[rule], allow_private_targets=True)


def test_confirms_bypass_against_vulnerable_validator(rsa_keypair, vulnerable_server):
    private_key, public_pem = rsa_keypair
    real_token = _build_real_rs256_token(private_key, {"sub": "juan", "role": "user"})
    port = vulnerable_server.server_address[1]

    result = probe_jwt_alg_confusion(
        _scope_manager(), "GET", f"http://127.0.0.1:{port}/protected",
        {"Authorization": f"Bearer {real_token}"}, "", real_token, public_pem,
    )

    assert result.ran is True
    assert result.bypass_likely is True
    assert result.status_code == 200


def test_no_false_positive_against_validator_that_fixes_the_algorithm(rsa_keypair, safe_server):
    private_key, public_pem = rsa_keypair
    real_token = _build_real_rs256_token(private_key, {"sub": "juan", "role": "user"})
    port = safe_server.server_address[1]

    result = probe_jwt_alg_confusion(
        _scope_manager(), "GET", f"http://127.0.0.1:{port}/protected",
        {"Authorization": f"Bearer {real_token}"}, "", real_token, public_pem,
    )

    assert result.ran is True
    assert result.bypass_likely is False
    assert result.status_code == 401


def test_out_of_scope_url_does_not_run(rsa_keypair):
    _, public_pem = rsa_keypair
    scope = ScopeManager(rules=[ScopeRule(host_pattern="otro-host.test", rule_type=ScopeRuleType.ALLOW)])
    result = probe_jwt_alg_confusion(
        scope, "GET", "http://127.0.0.1:9/protected", {}, "", "a.b.c", public_pem,
    )
    assert result.ran is False
