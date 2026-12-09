"""Pruebas de la configuracion de marca (white-label) para informes."""
from __future__ import annotations

from pathlib import Path

from vulnforge.core.reports.branding import ReportBranding, load_branding, save_branding


def test_default_branding_is_not_configured():
    assert ReportBranding().is_configured is False


def test_branding_with_any_field_set_is_configured():
    assert ReportBranding(firm_name="Acme Security").is_configured is True
    assert ReportBranding(accent_color="#2563eb").is_configured is True


def test_load_branding_returns_default_when_file_does_not_exist(tmp_path: Path):
    loaded = load_branding(base_dir=tmp_path)
    assert loaded == ReportBranding()


def test_save_and_load_round_trip(tmp_path: Path):
    original = ReportBranding(
        firm_name="Acme Security", logo_path="/tmp/logo.png", accent_color="#2563eb",
        footer_text="Confidencial - Acme Security", contact_email="contacto@acme.test",
    )
    save_branding(original, base_dir=tmp_path)
    loaded = load_branding(base_dir=tmp_path)
    assert loaded == original


def test_load_branding_ignores_corrupted_file(tmp_path: Path):
    (tmp_path / "branding.json").write_text("{ esto no es json valido", encoding="utf-8")
    loaded = load_branding(base_dir=tmp_path)
    assert loaded == ReportBranding()


def test_load_branding_ignores_unknown_fields_and_non_string_values(tmp_path: Path):
    (tmp_path / "branding.json").write_text(
        '{"firm_name": "Acme", "campo_desconocido": "x", "accent_color": 123}', encoding="utf-8"
    )
    loaded = load_branding(base_dir=tmp_path)
    assert loaded.firm_name == "Acme"
    assert loaded.accent_color == ""  # 123 no es str, se ignora en vez de romper
