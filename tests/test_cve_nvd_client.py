"""Prueba de integracion REAL (consulta la API publica del NVD, red de
verdad) de core.cve.nvd_client. Se salta automaticamente - no se simula
nada en su lugar - si no hay red o el NVD no responde (timeout, caido,
limite de tasa), ya que esta prueba no controla un servicio de un
tercero.
"""
from __future__ import annotations

import pytest

from vulnforge.core.cve.nvd_client import NvdQueryError, query_cves_for_product


def test_finds_the_well_known_apache_path_traversal_cve():
    # Apache httpd 2.4.49 es la version con el path traversal / RCE
    # ampliamente conocido CVE-2021-41773 (y CVE-2021-42013 en 2.4.50).
    try:
        matches = query_cves_for_product("Apache", "2.4.49", timeout=15.0)
    except NvdQueryError as exc:
        pytest.skip(f"NVD no respondio en este entorno: {exc}")

    cve_ids = {m.cve_id for m in matches}
    assert "CVE-2021-41773" in cve_ids, f"CVEs encontrados: {cve_ids}"
    match = next(m for m in matches if m.cve_id == "CVE-2021-41773")
    assert match.severity in {"critical", "high", "medium", "low"}
    assert match.description  # NVD trae una descripcion en ingles
