"""Pruebas del harness de validacion (core.validation): carga del corpus,
calculo de metricas (TP/FP/FN, precision/recall) y la corrida real de los
motores contra el corpus semilla etiquetado.

A diferencia del resto de la suite -que prueba que el codigo hace lo que
se escribio- la ultima prueba valida que las DETECCIONES del motor pasivo
sean correctas contra un ground-truth conocido: es la red de seguridad
contra regresiones de precision/recall."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnforge.core.validation import LabeledCase, load_corpus, run_validation
from vulnforge.core.validation import runner as runner_mod
from vulnforge.core.validation.corpus import CorpusError


def _write(path: Path, data) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


# --- Carga del corpus -------------------------------------------------

def test_load_corpus_from_dir_is_sorted_by_id(tmp_path):
    _write(tmp_path / "b.json", {"id": "zeta", "method": "GET", "url": "http://x/", "response_headers": {}})
    _write(tmp_path / "a.json", [{"id": "alpha", "method": "GET", "url": "http://x/", "response_headers": {}}])
    cases = load_corpus(tmp_path)
    assert [c.id for c in cases] == ["alpha", "zeta"]


def test_load_corpus_rejects_duplicate_ids(tmp_path):
    _write(tmp_path / "a.json", [
        {"id": "dup", "method": "GET", "url": "http://x/", "response_headers": {}},
        {"id": "dup", "method": "GET", "url": "http://x/", "response_headers": {}},
    ])
    with pytest.raises(CorpusError):
        load_corpus(tmp_path)


def test_load_corpus_rejects_missing_required_field(tmp_path):
    _write(tmp_path / "a.json", {"id": "x", "url": "http://x/"})  # falta method
    with pytest.raises(CorpusError):
        load_corpus(tmp_path)


def test_load_corpus_rejects_invalid_json(tmp_path):
    (tmp_path / "a.json").write_text("{no es json", encoding="utf-8")
    with pytest.raises(CorpusError):
        load_corpus(tmp_path)


# --- Metricas (con un motor falso para aislar la aritmetica) ----------

def _with_fake_engine(mapping: dict):
    """Registra un engine '_fake' que devuelve un set fijo por case.id."""
    runner_mod.SCAN_ENGINES["_fake"] = lambda c: set(mapping[c.id])


def _drop_fake_engine():
    runner_mod.SCAN_ENGINES.pop("_fake", None)


def test_metrics_count_tp_fp_fn_and_derive_precision_recall():
    cases = [
        LabeledCase(id="a", method="GET", url="http://x/", response_headers={}, engine="_fake",
                    expected_rule_ids={"r1", "r2"}, forbidden_rule_ids={"rbad"}),
        LabeledCase(id="b", method="GET", url="http://x/", response_headers={}, engine="_fake",
                    expected_rule_ids={"r3"}),
    ]
    _with_fake_engine({"a": {"r1", "rbad"}, "b": {"r3"}})
    try:
        report = run_validation(cases)
    finally:
        _drop_fake_engine()

    # a: TP={r1}, FN={r2}, FP={rbad}  |  b: TP={r3}
    assert report.tp == 2
    assert report.fn == 1
    assert report.fp == 1
    assert report.precision == pytest.approx(2 / 3)
    assert report.recall == pytest.approx(2 / 3)
    assert report.per_rule["r1"].tp == 1
    assert report.per_rule["r2"].fn == 1
    assert report.per_rule["rbad"].fp == 1
    assert report.cases_passed == 1  # solo b pasa limpio


def test_strict_mode_counts_unlabeled_detections_as_fp_unless_ignored():
    cases = [LabeledCase(id="a", method="GET", url="http://x/", response_headers={}, engine="_fake",
                         expected_rule_ids={"r1"})]
    _with_fake_engine({"a": {"r1", "noise"}})
    try:
        lenient = run_validation(cases)
        strict = run_validation(cases, strict=True)
        ignored = run_validation(cases, strict=True, ignore=frozenset({"noise"}))
    finally:
        _drop_fake_engine()

    assert lenient.fp == 0          # sin --strict, lo no etiquetado no cuenta
    assert strict.fp == 1           # con --strict, 'noise' es FP
    assert ignored.fp == 0          # salvo que se lo ignore explicitamente


def test_unknown_engine_raises():
    cases = [LabeledCase(id="a", method="GET", url="http://x/", response_headers={}, engine="nope")]
    with pytest.raises(runner_mod.UnknownEngineError):
        run_validation(cases)


# --- Integracion contra el motor pasivo real --------------------------

def test_passive_adapter_detects_missing_httponly():
    case = LabeledCase(
        id="c", method="GET", url="https://x.test/login",
        response_headers={"Set-Cookie": "S=1; Secure; SameSite=Lax"},
        engine="passive",
        expected_rule_ids={"cookie-missing-httponly"},
        forbidden_rule_ids={"cookie-missing-secure", "cookie-missing-samesite"},
    )
    report = run_validation([case])
    assert report.failing_cases == []
    assert report.per_rule["cookie-missing-httponly"].tp == 1


def test_passive_engine_is_clean_against_the_seed_corpus():
    corpus = Path(__file__).resolve().parents[1] / "validation_corpus" / "passive"
    report = run_validation(load_corpus(corpus))
    assert report.results, "el corpus semilla no deberia estar vacio"
    assert report.failing_cases == []
    assert report.precision == 1.0
    assert report.recall == 1.0
    # Linea base de cobertura: el corpus crece, no se encoge en silencio.
    # Si alguien borra casos, esto lo nota.
    assert len(report.results) >= 33
    assert len(report.per_rule) >= 24
