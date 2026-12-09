"""Compara los endpoints declarados en una especificacion OpenAPI contra
lo que realmente aparece en el historial HTTP (seccion 10 de la
especificacion: "Comparar los endpoints declarados con los
observados... Detectar rutas documentadas que no se han probado").

Logica pura: recibe el spec ya parseado y una lista de (metodo, url)
observadas; no toca la base de datos ni la red.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from vulnforge.core.api.openapi_importer import ApiEndpointSpec, OpenApiSpec, path_template_to_regex


@dataclass
class CoverageEntry:
    method: str
    path_template: str
    documented: bool
    tested: bool
    example_observed_url: str | None = None


def compute_coverage(spec: OpenApiSpec, observed: list[tuple[str, str]]) -> list[CoverageEntry]:
    """`observed` es una lista de (metodo, url) tomadas del historial HTTP."""
    observed_paths = [(method.upper(), urlsplit(url).path, url) for method, url in observed]

    entries: list[CoverageEntry] = []
    matched_observed_indices: set[int] = set()

    for endpoint in spec.endpoints:
        full_template = (spec.base_path or "") + endpoint.path
        pattern = path_template_to_regex(full_template)
        pattern_no_base = path_template_to_regex(endpoint.path)

        match = None
        for index, (obs_method, obs_path, obs_url) in enumerate(observed_paths):
            if obs_method != endpoint.method:
                continue
            if pattern.match(obs_path) or pattern_no_base.match(obs_path):
                match = obs_url
                matched_observed_indices.add(index)
                break

        entries.append(
            CoverageEntry(
                method=endpoint.method,
                path_template=full_template,
                documented=True,
                tested=match is not None,
                example_observed_url=match,
            )
        )

    # Lo observado que no coincide con ningun endpoint documentado: rutas
    # "sombra" (usadas pero no documentadas), potencialmente interesantes
    # desde el punto de vista de seguridad (endpoints de depuracion, APIs
    # internas no publicadas, versiones viejas sin retirar, etc.).
    seen_undocumented: set[tuple[str, str]] = set()
    for index, (obs_method, obs_path, obs_url) in enumerate(observed_paths):
        if index in matched_observed_indices:
            continue
        key = (obs_method, obs_path)
        if key in seen_undocumented:
            continue
        seen_undocumented.add(key)
        entries.append(
            CoverageEntry(
                method=obs_method, path_template=obs_path, documented=False,
                tested=True, example_observed_url=obs_url,
            )
        )

    return entries


def summarize_coverage(entries: list[CoverageEntry]) -> dict[str, int]:
    return {
        "documentados_probados": sum(1 for e in entries if e.documented and e.tested),
        "documentados_sin_probar": sum(1 for e in entries if e.documented and not e.tested),
        "no_documentados_pero_usados": sum(1 for e in entries if not e.documented),
    }
