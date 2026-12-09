"""Pruebas de que el white-label (core.reports.branding) realmente
cambia lo que dibuja el PDF: se reemplaza el canvas real de reportlab
por uno falso que graba cada llamada, para verificar el contenido
exacto que se dibuja (texto, color) sin tener que parsear bytes de PDF
comprimidos.
"""
from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors

from vulnforge.core.reports.generator import ReportData
from vulnforge.core.reports.branding import ReportBranding
from vulnforge.core.reports.pdf import _content_page, _cover_page, write_pdf


class _FakePath:
    def rect(self, *a, **k):
        return None

    def moveTo(self, *a, **k):
        return None

    def lineTo(self, *a, **k):
        return None

    def close(self, *a, **k):
        return None


class _RecordingCanvas:
    """Imita lo minimo del canvas de reportlab que las plantillas usan,
    grabando cada llamada relevante para poder inspeccionarla despues."""

    def __init__(self):
        self.calls: list[tuple] = []
        self._fill_color = None

    def __getattr__(self, name):
        def _noop(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return None
        return _noop

    def setFillColor(self, color):
        self._fill_color = color
        self.calls.append(("setFillColor", (color,), {}))

    def drawCentredString(self, x, y, text):
        self.calls.append(("drawCentredString", (x, y, text), {"fill": self._fill_color}))

    def drawString(self, x, y, text):
        self.calls.append(("drawString", (x, y, text), {"fill": self._fill_color}))

    def drawRightString(self, x, y, text):
        self.calls.append(("drawRightString", (x, y, text), {}))

    def beginPath(self):
        return _FakePath()


def _report() -> ReportData:
    return ReportData(
        project_name="Demo", generated_at="2026-01-01T00:00:00+00:00", scope_rules=[],
        allow_private_targets=False, total_transactions_tested=0, severity_counts={},
        confidence_counts={}, findings=[],
    )


class _FakeDoc:
    leftMargin = 10
    rightMargin = 10
    page = 1


def test_cover_page_without_branding_uses_vulnforgeth_defaults():
    canv = _RecordingCanvas()
    _cover_page(_report())(canv, _FakeDoc())
    texts = [c[1][2] for c in canv.calls if c[0] == "drawCentredString"]
    assert "VulnForgeTH" in texts
    assert any("uso exclusivo del cliente y del equipo autorizado" in t for t in texts)


def test_cover_page_with_branding_uses_firm_name_and_custom_footer():
    branding = ReportBranding(firm_name="Acme Security", footer_text="Confidencial - propiedad de Acme Security")
    canv = _RecordingCanvas()
    _cover_page(_report(), branding)(canv, _FakeDoc())
    texts = [c[1][2] for c in canv.calls if c[0] == "drawCentredString"]
    assert "Acme Security" in texts
    assert "VulnForgeTH" not in texts
    assert "Confidencial - propiedad de Acme Security" in texts


def test_cover_page_with_custom_accent_color_is_used_for_project_name():
    branding = ReportBranding(firm_name="Acme", accent_color="#2563eb")
    canv = _RecordingCanvas()
    _cover_page(_report(), branding)(canv, _FakeDoc())
    project_name_calls = [c for c in canv.calls if c[0] == "drawCentredString" and c[1][2] == "Demo"]
    assert len(project_name_calls) == 1
    assert project_name_calls[0][2]["fill"] == colors.HexColor("#2563eb")


def test_content_page_header_uses_branding():
    branding = ReportBranding(firm_name="Acme Security")
    canv = _RecordingCanvas()
    _content_page(_report(), branding)(canv, _FakeDoc())
    header_texts = [c[1][2] for c in canv.calls if c[0] == "drawString"]
    assert "Acme Security" in header_texts
    assert "VulnForgeTH" not in header_texts


def test_write_pdf_accepts_branding_and_still_produces_a_valid_pdf(tmp_path: Path):
    branding = ReportBranding(firm_name="Acme Security", accent_color="#2563eb")
    out_path = tmp_path / "informe_whitelabel.pdf"
    result = write_pdf(_report(), out_path, branding=branding)
    assert result == out_path
    assert out_path.read_bytes().startswith(b"%PDF")


def test_write_pdf_falls_back_to_default_logo_when_custom_path_is_invalid(tmp_path: Path):
    branding = ReportBranding(firm_name="Acme Security", logo_path="/ruta/que/no/existe.png")
    out_path = tmp_path / "informe_logo_invalido.pdf"
    result = write_pdf(_report(), out_path, branding=branding)  # no debe lanzar excepcion
    assert result.exists()
