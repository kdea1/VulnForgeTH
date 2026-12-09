"""Analizador TLS (seccion 15): inspecciona el certificado y la
configuracion TLS de un servidor autorizado. Solo hace el handshake TLS
(como `openssl s_client` o `curl -v`), nunca envia una solicitud HTTP de
verdad - es deliberadamente de solo lectura/no intrusivo.

Como el certificado puede no ser de confianza (self-signed, vencido,
nombre que no coincide), se hace la conexion dos veces: una con
validacion normal (para saber si el certificado SERIA aceptado por un
navegador) y otra sin validar (para poder inspeccionar el certificado
igual y explicar por que no es de confianza). Esto nunca debilita la
validacion por defecto del resto de la aplicacion: es exclusivo de este
modulo de inspeccion.
"""
from __future__ import annotations

import datetime as _dt
import socket
import ssl
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.x509.oid import NameOID

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding
from vulnforge.core.scope_manager import ScopeManager

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
EXPIRY_WARNING_DAYS = 30


@dataclass
class TlsCertificateInfo:
    host: str
    port: int
    subject_cn: str | None = None
    issuer_cn: str | None = None
    san_names: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_until_expiry: int | None = None
    is_expired: bool = False
    is_self_signed: bool = False
    trusted: bool = False
    verification_error: str = ""
    protocol_version: str | None = None
    cipher_name: str | None = None
    error: str = ""


def _cert_not_before_after(cert: x509.Certificate) -> tuple[_dt.datetime, _dt.datetime]:
    # cryptography >= 42 expone las variantes *_utc (aware); las anteriores
    # devuelven naive. Normalizamos a aware UTC para poder restar fechas.
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(
        tzinfo=_dt.timezone.utc
    )
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
        tzinfo=_dt.timezone.utc
    )
    return not_before, not_after


def inspect_tls_certificate(
    host: str, port: int, scope_manager: ScopeManager, timeout: float = 10.0
) -> TlsCertificateInfo:
    decision = scope_manager.check_host(host)
    if not decision.allowed:
        return TlsCertificateInfo(host=host, port=port, error=f"Fuera de alcance: {decision.reason}")

    trusted = True
    verification_error = ""
    try:
        trust_ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with trust_ctx.wrap_socket(sock, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as exc:
        trusted = False
        verification_error = str(exc)
    except (ssl.SSLError, OSError) as exc:
        return TlsCertificateInfo(host=host, port=port, error=f"No se pudo conectar: {exc}")

    try:
        inspect_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        inspect_ctx.check_hostname = False
        inspect_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with inspect_ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert_bin = tls_sock.getpeercert(binary_form=True)
                protocol_version = tls_sock.version()
                cipher = tls_sock.cipher()
                cipher_name = cipher[0] if cipher else None
    except (ssl.SSLError, OSError) as exc:
        return TlsCertificateInfo(
            host=host, port=port, error=f"No se pudo inspeccionar el certificado: {exc}"
        )

    if cert_bin is None:
        return TlsCertificateInfo(host=host, port=port, error="El servidor no presento un certificado.")

    cert = x509.load_der_x509_certificate(cert_bin)
    not_before, not_after = _cert_not_before_after(cert)
    now = _dt.datetime.now(_dt.timezone.utc)
    days_until_expiry = (not_after - now).days

    subject_cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_cn_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = subject_cn_attrs[0].value if subject_cn_attrs else None
    issuer_cn = issuer_cn_attrs[0].value if issuer_cn_attrs else None

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_names = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san_names = []

    return TlsCertificateInfo(
        host=host, port=port, subject_cn=subject_cn, issuer_cn=issuer_cn, san_names=san_names,
        not_before=not_before.isoformat(), not_after=not_after.isoformat(),
        days_until_expiry=days_until_expiry, is_expired=days_until_expiry < 0,
        is_self_signed=(cert.subject == cert.issuer), trusted=trusted,
        verification_error=verification_error, protocol_version=protocol_version,
        cipher_name=cipher_name,
    )


def build_tls_findings(info: TlsCertificateInfo) -> list[Finding]:
    if info.error:
        return []

    findings: list[Finding] = []
    url = f"https://{info.host}:{info.port}/"

    def _finding(rule_id, title, severity, confidence, evidence, description, recommendation):
        return Finding(
            rule_id=rule_id, title=title, category="tls", severity=severity.value,
            confidence=confidence.value, url=url, method="TLS-HANDSHAKE", evidence=evidence,
            description=description, recommendation=recommendation, engine="tls",
        )

    if info.is_expired:
        findings.append(
            _finding(
                "tls-certificate-expired", "El certificado TLS esta vencido",
                Severity.HIGH, ConfidenceLevel.CONFIRMED,
                f"not_after={info.not_after}",
                "El certificado presentado ya expiro; los navegadores mostraran una advertencia de seguridad.",
                "Renovar el certificado de inmediato.",
            )
        )
    elif info.days_until_expiry is not None and info.days_until_expiry < EXPIRY_WARNING_DAYS:
        findings.append(
            _finding(
                "tls-certificate-expiring-soon", f"El certificado TLS vence en {info.days_until_expiry} dia(s)",
                Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                f"not_after={info.not_after}",
                "El certificado expira pronto; si no se renueva a tiempo, el sitio quedara con una advertencia de seguridad.",
                "Programar la renovacion del certificado antes de la fecha de expiracion.",
            )
        )

    if not info.trusted:
        findings.append(
            _finding(
                "tls-certificate-not-trusted", "El certificado TLS no es de confianza",
                Severity.MEDIUM, ConfidenceLevel.CONFIRMED,
                info.verification_error,
                "El certificado no valida con la cadena de confianza estandar del sistema (puede ser "
                "autofirmado, estar vencido, o no coincidir con el nombre del host).",
                "Usar un certificado emitido por una autoridad de confianza publica para servicios expuestos a internet.",
            )
        )

    if info.is_self_signed:
        findings.append(
            _finding(
                "tls-certificate-self-signed", "El certificado TLS es autofirmado",
                Severity.INFORMATIONAL, ConfidenceLevel.INFORMATIVE,
                f"subject={info.subject_cn}  issuer={info.issuer_cn}",
                "El emisor y el titular del certificado coinciden: es un certificado autofirmado, "
                "aceptable en un laboratorio pero no para un servicio publico de produccion.",
                "Reemplazar por un certificado emitido por una CA publica si el servicio es de produccion.",
            )
        )

    if info.protocol_version in WEAK_PROTOCOLS:
        findings.append(
            _finding(
                "tls-weak-protocol-version", f"Protocolo TLS obsoleto negociado: {info.protocol_version}",
                Severity.HIGH, ConfidenceLevel.CONFIRMED,
                f"protocol_version={info.protocol_version}",
                "El servidor acepto negociar una version de (S)TLS considerada obsoleta e insegura.",
                "Deshabilitar SSLv2/SSLv3/TLSv1.0/TLSv1.1 en el servidor; exigir TLS 1.2 como minimo.",
            )
        )

    return findings
