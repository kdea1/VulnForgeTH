"""Pruebas de la autoridad certificadora local (CA) y certificados hoja."""
from __future__ import annotations

from pathlib import Path

from cryptography import x509

from vulnforge.core.proxy.certificate_authority import CertificateAuthority


def test_ca_is_created_on_first_use(tmp_path: Path):
    ca = CertificateAuthority(ca_dir=tmp_path)
    assert ca.ca_cert_path.exists()
    assert ca.ca_key_path.exists()


def test_ca_is_reused_on_second_instantiation(tmp_path: Path):
    ca1 = CertificateAuthority(ca_dir=tmp_path)
    cert_bytes_1 = ca1.ca_cert_path.read_bytes()

    ca2 = CertificateAuthority(ca_dir=tmp_path)
    cert_bytes_2 = ca2.ca_cert_path.read_bytes()

    assert cert_bytes_1 == cert_bytes_2  # no se regenero la CA


def test_leaf_certificate_is_signed_by_local_ca(tmp_path: Path):
    ca = CertificateAuthority(ca_dir=tmp_path)
    cert_path, key_path = ca.get_leaf_cert_paths("app.objetivo-autorizado.test")

    leaf_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    ca_cert = x509.load_pem_x509_certificate(ca.ca_cert_path.read_bytes())

    assert leaf_cert.issuer == ca_cert.subject
    assert key_path.exists()


def test_leaf_certificate_is_cached(tmp_path: Path):
    ca = CertificateAuthority(ca_dir=tmp_path)
    cert_path_1, _ = ca.get_leaf_cert_paths("repetido.test")
    bytes_1 = cert_path_1.read_bytes()

    cert_path_2, _ = ca.get_leaf_cert_paths("repetido.test")
    bytes_2 = cert_path_2.read_bytes()

    assert cert_path_1 == cert_path_2
    assert bytes_1 == bytes_2


def test_export_ca_certificate_only_exports_public_cert(tmp_path: Path):
    ca = CertificateAuthority(ca_dir=tmp_path)
    export_path = tmp_path / "exported.pem"
    ca.export_ca_certificate(export_path)

    exported = export_path.read_bytes()
    assert exported == ca.ca_cert_path.read_bytes()
    assert b"PRIVATE KEY" not in exported
