"""Pruebas de integracion: la prueba de JWT Algorithm Confusion corrida
desde un proyecto real persiste un hallazgo cuando el bypass parece
confirmado, exige confirmacion explicita para metodos no idempotentes,
y no corre si no encuentra ningun JWT en la transaccion."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from vulnforge.core.models import ScopeRuleType
from vulnforge.core.project_manager import ProjectManager


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


@pytest.fixture(scope="module")
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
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
    import hashlib
    import hmac

    header_b64, payload_b64, signature_b64 = token.split(".")
    expected = hmac.new(public_pem, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
    return hmac.compare_digest(expected, _b64url_decode(signature_b64))


class _VulnerableHandler(BaseHTTPRequestHandler):
    public_pem: bytes = b""

    def log_message(self, *_args):
        pass

    def do_GET(self):
        token = self.headers.get("Authorization", "").replace("Bearer ", "").strip()
        parts = token.split(".")
        if len(parts) != 3:
            self._respond(401, b"no token")
            return
        header = json.loads(_b64url_decode(parts[0]))
        alg = header.get("alg")
        ok = (alg == "RS256" and _verify_rs256(self.public_pem, token)) or (
            alg == "HS256" and _verify_hs256_with_public_key_bytes(self.public_pem, token)
        )
        self._respond(200 if ok else 401, b"bienvenido" if ok else b"firma invalida")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab_server(rsa_keypair):
    _, public_pem = rsa_keypair
    _VulnerableHandler.public_pem = public_pem
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def project(tmp_path: Path, lab_server):
    pm = ProjectManager(projects_dir=tmp_path)
    proj = pm.create_project("JwtAlgConfusion", allow_private_targets=True)
    proj.add_scope_rule("127.0.0.1", ScopeRuleType.ALLOW)
    yield proj
    proj.close()


def _record_authenticated_transaction(project, lab_server, rsa_keypair, method="GET"):
    private_key, _ = rsa_keypair
    token = _build_real_rs256_token(private_key, {"sub": "juan", "role": "user"})
    port = lab_server.server_address[1]
    return project.record_transaction(
        method=method, url=f"http://127.0.0.1:{port}/protected",
        request_headers={"Authorization": f"Bearer {token}"}, request_body="",
        status_code=200, response_headers={}, response_body="bienvenido",
        response_size=9, duration_ms=5.0, error="", source="repeater",
    )


def test_confirmed_bypass_persists_a_finding(project, lab_server, rsa_keypair):
    tx = _record_authenticated_transaction(project, lab_server, rsa_keypair)
    _, public_pem = rsa_keypair

    result = project.run_jwt_alg_confusion_probe(tx.id, public_pem.decode("utf-8"))

    assert result.bypass_likely is True
    findings = project.list_findings()
    assert any(f.rule_id == "jwt-alg-confusion-rs256-to-hs256" for f in findings)
    finding = next(f for f in findings if f.rule_id == "jwt-alg-confusion-rs256-to-hs256")
    assert finding.severity.value == "critical"
    assert finding.confidence.value == "potential"


def test_mutating_method_requires_explicit_confirmation(project, lab_server, rsa_keypair):
    tx = _record_authenticated_transaction(project, lab_server, rsa_keypair, method="POST")
    _, public_pem = rsa_keypair

    result = project.run_jwt_alg_confusion_probe(tx.id, public_pem.decode("utf-8"))

    assert result.ran is False
    assert project.list_findings() == []


def test_transaction_without_jwt_does_not_run(project, lab_server):
    port = lab_server.server_address[1]
    tx = project.record_transaction(
        method="GET", url=f"http://127.0.0.1:{port}/protected", request_headers={}, request_body="",
        status_code=401, response_headers={}, response_body="no token",
        response_size=8, duration_ms=5.0, error="", source="repeater",
    )
    result = project.run_jwt_alg_confusion_probe(tx.id, "fake-key")
    assert result.ran is False


def test_transaction_that_does_not_exist_returns_none(project):
    assert project.run_jwt_alg_confusion_probe(99999, "fake-key") is None
