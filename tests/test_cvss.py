"""Pruebas de la calculadora CVSS 3.1 contra vectores de referencia bien
conocidos (publicados por FIRST.org y usados en incidentes reales como
Log4Shell), para verificar la formula sin inventar ningun numero."""
from __future__ import annotations

import pytest

from vulnforge.core.cvss import (
    InvalidCvssVectorError,
    build_vector,
    compute_base_score,
    parse_vector,
    severity_rating,
)


def test_critical_network_vector_scores_9_8():
    # Vector tipico de una RCE sin autenticacion ni interaccion del usuario
    # (el mismo patron que Log4Shell/CVE-2021-44228).
    result = compute_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert result.score == 9.8
    assert result.severity == "Critica"


def test_scope_changed_critical_vector_scores_10_0():
    result = compute_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert result.score == 10.0
    assert result.severity == "Critica"


def test_reflected_xss_style_vector_scores_5_4():
    # AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N: patron tipico de un XSS reflejado
    # (requiere que la victima interactue, impacto bajo en C/I, nulo en A).
    # Verificado a mano con la formula oficial de CVSS 3.1 (no es un numero
    # de memoria): ISS=0.3916, Impact=2.514072, Exploitability=2.834655,
    # suma=5.348727 -> RoundUp = 5.4.
    result = compute_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N")
    assert result.score == 5.4
    assert result.severity == "Media"


def test_local_low_impact_vector_is_low_severity():
    result = compute_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert 0.1 <= result.score < 4.0
    assert result.severity == "Baja"


def test_no_impact_vector_scores_zero():
    result = compute_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert result.score == 0.0
    assert result.severity == "Ninguna"


def test_parse_vector_accepts_prefix_and_rejects_unknown_metric():
    metrics = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert metrics["AV"] == "N"
    with pytest.raises(InvalidCvssVectorError):
        parse_vector("CVSS:3.1/XX:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def test_parse_vector_rejects_invalid_value():
    with pytest.raises(InvalidCvssVectorError):
        parse_vector("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def test_parse_vector_rejects_missing_metric():
    with pytest.raises(InvalidCvssVectorError):
        parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N")


def test_parse_vector_rejects_cvss_3_0():
    with pytest.raises(InvalidCvssVectorError):
        parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def test_build_vector_round_trips_with_parse():
    metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
    vector = build_vector(metrics)
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert parse_vector(vector) == metrics


def test_build_vector_rejects_incomplete_metrics():
    with pytest.raises(InvalidCvssVectorError):
        build_vector({"AV": "N"})


@pytest.mark.parametrize(
    "score,expected",
    [(0.0, "Ninguna"), (1.0, "Baja"), (3.9, "Baja"), (4.0, "Media"),
     (6.9, "Media"), (7.0, "Alta"), (8.9, "Alta"), (9.0, "Critica"), (10.0, "Critica")],
)
def test_severity_rating_boundaries(score, expected):
    assert severity_rating(score) == expected
