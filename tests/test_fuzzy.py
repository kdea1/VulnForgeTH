"""Pruebas de la busqueda difusa de la paleta de comandos."""
from __future__ import annotations

from vulnforge.core.fuzzy import fuzzy_score, rank

COMMANDS = [
    "Ir a Dashboard", "Ir a Proyectos", "Ir a Proxy", "Ir a HTTP History", "Ir a Repeater",
    "Ir a Vulnerabilidades", "Ir a Autenticación", "Escanear historial (pasivo)",
    "Escanear activamente", "Generar informe", "Iniciar / detener proxy",
]


def test_letters_must_appear_in_order():
    assert fuzzy_score("vlns", "Vulnerabilidades") is not None
    assert fuzzy_score("snlv", "Vulnerabilidades") is None


def test_case_and_accents_are_ignored():
    assert fuzzy_score("AUTENTICACION", "Ir a Autenticación") is not None
    assert fuzzy_score("autenticación", "Ir a Autenticacion") is not None


def test_empty_query_matches_everything_in_original_order():
    assert rank("", COMMANDS) == COMMANDS


def test_word_start_matches_rank_first():
    assert rank("proxy", COMMANDS)[0] == "Ir a Proxy"
    assert rank("inf", COMMANDS)[0] == "Generar informe"
    assert rank("esc act", COMMANDS)[0] == "Escanear activamente"


def test_non_matching_items_are_dropped():
    results = rank("repe", COMMANDS)
    assert results[0] == "Ir a Repeater"
    assert "Ir a Dashboard" not in results


def test_rank_supports_a_key_function():
    items = [{"t": "Generar informe"}, {"t": "Ir a Proxy"}]
    assert rank("prox", items, key=lambda x: x["t"]) == [{"t": "Ir a Proxy"}]


def test_a_contiguous_match_beats_scattered_letters():
    # Regresion: "inform" agarraba la "i" de "Ir" en "Ir a Informes" y lo
    # dejaba por debajo de comandos peores.
    items = ["Comparar con un informe anterior", "Generar informe (PDF/HTML)", "Ir a Informes"]
    assert rank("informes", items)[0] == "Ir a Informes"
    assert rank("inform", items)[0] == "Ir a Informes"  # mas corto, misma calidad de coincidencia
