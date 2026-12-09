"""Pruebas de los perfiles de escaneo."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnforge.core.scan_profiles import BUILTIN_PROFILES, ScanProfileStore
from vulnforge.core.scanner.active.engine import ActiveScanConfig


@pytest.fixture
def store(tmp_path: Path) -> ScanProfileStore:
    return ScanProfileStore(tmp_path / "scan_profiles.json")


def test_builtins_are_always_present(store):
    names = store.names()
    for name in BUILTIN_PROFILES:
        assert name in names


def test_builtin_configs_round_trip_to_active_scan_config(store):
    safe = store.get_config("Solo seguro (sin mutar, sin smuggling)")
    assert isinstance(safe, ActiveScanConfig)
    assert safe.include_mutating_methods is False
    assert safe.enable_http_smuggling is False
    exhaustive = store.get_config("Exhaustivo (POST/PUT + smuggling)")
    assert exhaustive.include_mutating_methods is True
    assert exhaustive.enable_http_smuggling is True
    assert exhaustive.max_requests_per_transaction == 80


def test_save_and_reload_a_user_profile(tmp_path):
    path = tmp_path / "p.json"
    ScanProfileStore(path).save_profile("Solo SQLi", ActiveScanConfig(
        enable_xss=False, enable_ssrf=False, enable_stored_xss=False, enable_sqli=True,
    ))
    # Una instancia nueva (otra "sesion") lee el perfil guardado.
    config = ScanProfileStore(path).get_config("Solo SQLi")
    assert config.enable_sqli is True
    assert config.enable_xss is False


def test_cannot_overwrite_or_delete_a_builtin(store):
    with pytest.raises(ValueError):
        store.save_profile("Equilibrado (por defecto)", ActiveScanConfig())
    with pytest.raises(ValueError):
        store.delete_profile("Equilibrado (por defecto)")


def test_delete_user_profile(store):
    store.save_profile("Temporal", ActiveScanConfig())
    assert "Temporal" in store.names()
    store.delete_profile("Temporal")
    assert "Temporal" not in store.names()


def test_empty_name_is_rejected(store):
    with pytest.raises(ValueError):
        store.save_profile("   ", ActiveScanConfig())


def test_corrupt_file_falls_back_to_builtins(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("esto no es json", encoding="utf-8")
    store = ScanProfileStore(path)
    assert set(BUILTIN_PROFILES).issubset(store.names())
