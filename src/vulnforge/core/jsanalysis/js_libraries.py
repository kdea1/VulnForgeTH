"""Analisis de archivos JavaScript ya descargados: identifica la
version de un puñado de librerias client-side extremadamente comunes
a partir de su comentario de cabecera/banner tipico (jQuery, AngularJS,
Lodash, Moment.js, Bootstrap, Handlebars) y la compara contra una tabla
curada de versiones con CVEs publicos conocidos - sin consultar ningun
servicio externo (a diferencia de core.cve.correlator, que si consulta
el NVD por banners de SERVIDOR; esto es el equivalente para librerias
que corren en el NAVEGADOR, detectadas por su propio banner de version).

Pasivo y deliberadamente conservador: la version que anuncia el propio
archivo puede no coincidir con el codigo real si fue parcheado sin
actualizar el comentario, por eso la confianza siempre queda en
POTENTIAL. La tabla de versiones vulnerables es deliberadamente chica
(no un reemplazo de una base como Retire.js) - cubre los casos mas
comunes y de mayor impacto en bug bounties reales.
"""
from __future__ import annotations

import re

from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.scanner.finding import Finding


def _parse_version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def _version_lt(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    return (a + (0, 0, 0))[:3] < (b + (0, 0, 0))[:3]


# (nombre, regex_version, max_version_segura_excluida (None = toda version conocida es vulnerable), cve_refs, nota)
_LIBRARY_SIGNATURES = (
    (
        "jquery",
        re.compile(r"jQuery\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE),
        "3.5.0",
        ["CVE-2020-11022", "CVE-2020-11023"],
        "Versiones de jQuery anteriores a 3.5.0 son vulnerables a XSS via htmlPrefilter cuando se "
        "pasan HTML con atributos no confiables a metodos como .html(), .append() o .add().",
    ),
    (
        "angularjs",
        re.compile(r"AngularJS\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE),
        None,
        ["CVE-2024-21490"],
        "AngularJS (1.x) llego a End-Of-Life en enero de 2022: ya no recibe parches de seguridad "
        "para ninguna version, e historicamente tuvo varios bypasses conocidos de su sandbox de "
        "expresiones (fuente de XSS via Client-Side Template Injection).",
    ),
    (
        "lodash",
        re.compile(r"lodash\s*(?:v|version[:\s]+)?(\d+\.\d+\.\d+)", re.IGNORECASE),
        "4.17.21",
        ["CVE-2021-23337", "CVE-2020-8203"],
        "Versiones de Lodash anteriores a 4.17.21 son vulnerables a Prototype Pollution (vias "
        "_.merge/_.zipObjectDeep/_.set) que puede derivar en RCE si el resultado llega a un "
        "sink del lado del servidor, o en XSS/DoS del lado del cliente.",
    ),
    (
        "moment",
        re.compile(r"moment\.js\s*(?:v|version[:\s]+)?(\d+\.\d+\.\d+)", re.IGNORECASE),
        "2.29.4",
        ["CVE-2022-24785", "CVE-2022-31129"],
        "Versiones de Moment.js anteriores a 2.29.4 son vulnerables a Path Traversal al parsear "
        "locales no confiables, y a ReDoS (Regular Expression Denial of Service) al parsear "
        "fechas con formato no confiable.",
    ),
    (
        "bootstrap",
        re.compile(r"Bootstrap\s+v(\d+\.\d+\.\d+)", re.IGNORECASE),
        "4.3.1",
        ["CVE-2019-8331"],
        "Versiones de Bootstrap anteriores a 4.3.1 (y toda la serie 3.x anterior a 3.4.1) son "
        "vulnerables a XSS en los componentes tooltip/popover/affix via la opcion data-template "
        "cuando el contenido no se sanitiza.",
    ),
    (
        "handlebars",
        re.compile(r"handlebars\s+v(\d+\.\d+\.\d+)", re.IGNORECASE),
        "4.7.7",
        ["CVE-2021-23369", "CVE-2021-23383"],
        "Versiones de Handlebars.js anteriores a 4.7.7 son vulnerables a Prototype Pollution al "
        "compilar templates no confiables, derivando potencialmente en RCE del lado del servidor "
        "si el template se compila ahi tambien.",
    ),
)


def _looks_like_js(url: str, content_type: str) -> bool:
    return "javascript" in content_type.lower() or url.lower().split("?")[0].endswith(".js")


def check_js_vulnerable_libraries(
    method: str, url: str, response_headers: dict, response_body: str, transaction_id: int | None
) -> list[Finding]:
    content_type = ""
    for key, value in (response_headers or {}).items():
        if key.lower() == "content-type":
            content_type = value
            break

    if not _looks_like_js(url, content_type):
        return []

    body = response_body or ""
    findings: list[Finding] = []

    for name, pattern, max_safe_version, cve_refs, note in _LIBRARY_SIGNATURES:
        match = pattern.search(body)
        if not match:
            continue
        version_text = match.group(1)
        detected = _parse_version(version_text)

        if max_safe_version is None:
            vulnerable = True
        else:
            vulnerable = _version_lt(detected, _parse_version(max_safe_version))
        if not vulnerable:
            continue

        findings.append(
            Finding(
                rule_id=f"js-vulnerable-library-{name}",
                title=f"Posible version vulnerable de {name} ({version_text})",
                category="js-vulnerable-component",
                severity=Severity.MEDIUM.value,
                confidence=ConfidenceLevel.POTENTIAL.value,
                url=url, method=method,
                evidence=f"El archivo anuncia {name} v{version_text} en su comentario de cabecera.",
                description=(
                    f"{note} La version detectada ({version_text}) puede no coincidir con el codigo "
                    "real si la libreria fue parcheada sin actualizar el comentario de version - "
                    "verificar manualmente antes de reportar como confirmado."
                ),
                recommendation=f"Actualizar {name} a una version reciente sin los CVEs listados.",
                transaction_id=transaction_id,
                references=[f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cve_refs],
                engine="js",
            )
        )

    return findings
