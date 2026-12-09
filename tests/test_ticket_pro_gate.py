"""Crear tickets en GitHub/Jira es una funcion Pro: sin licencia valida el
boton queda deshabilitado, y aunque algo llame al handler igual no se piden
credenciales ni se lanza el hilo que crea el ticket.

Se construye el panel real (Qt sin pantalla). Los stores del panel apuntan a
una carpeta temporal para que la prueba nunca toque ~/.vulnforge."""
from __future__ import annotations

import inspect
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QMessageBox

import vulnforge.ui.panels.vulnerabilities_panel as vp
from vulnforge.core.integrations.credential_store import CredentialStore
from vulnforge.core.scan_profiles import ScanProfileStore


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def panel(qapp, tmp_path, monkeypatch):
    monkeypatch.setattr(
        vp, "CredentialStore",
        lambda: CredentialStore(store_path=tmp_path / "integrations.enc", key_path=tmp_path / "secret.key"),
    )
    monkeypatch.setattr(vp, "ScanProfileStore", lambda: ScanProfileStore(path=tmp_path / "scan_profiles.json"))
    monkeypatch.setattr(vp, "is_pro_unlocked", lambda: False)
    return vp.VulnerabilitiesPanel()


def _set_license(monkeypatch, unlocked: bool) -> None:
    monkeypatch.setattr(vp, "is_pro_unlocked", lambda: unlocked)


def test_ticket_button_is_disabled_and_explains_why_without_a_license(panel):
    assert panel.create_ticket_btn.isEnabled() is False
    tooltip = panel.create_ticket_btn.toolTip()
    assert "Pro" in tooltip and "GitHub/Jira" in tooltip


def test_ticket_button_enables_once_a_license_is_active(panel, monkeypatch):
    _set_license(monkeypatch, True)
    panel.refresh_license_state()
    assert panel.create_ticket_btn.isEnabled() is True
    assert panel.create_ticket_btn.toolTip() == ""


def test_removing_the_license_disables_the_button_again(panel, monkeypatch):
    _set_license(monkeypatch, True)
    panel.refresh_license_state()
    assert panel.create_ticket_btn.isEnabled() is True
    _set_license(monkeypatch, False)
    panel.refresh_license_state()
    assert panel.create_ticket_btn.isEnabled() is False


def test_calling_the_handler_without_a_license_does_nothing_but_explain(panel, monkeypatch):
    # Segunda barrera: aunque el boton estuviera habilitado por error, sin
    # licencia no se piden credenciales ni se arranca el hilo del ticket.
    shown = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: shown.append(a))

    def _no_debe_pedir_credenciales(service):
        raise AssertionError("no se deben pedir credenciales sin licencia Pro")

    monkeypatch.setattr(panel._credential_store, "get", _no_debe_pedir_credenciales)

    panel._create_ticket()

    assert len(shown) == 1
    assert "Funcion Pro" in shown[0][1]
    assert not hasattr(panel, "_ticket_worker")


def test_finishing_a_ticket_does_not_reenable_a_locked_button(panel, monkeypatch):
    # Antes los handlers de "terminado/error" hacian setEnabled(True) a
    # ciegas; ahora releen la licencia.
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: None)
    panel._on_ticket_done(False, "", "fallo de red")
    assert panel.create_ticket_btn.isEnabled() is False
    panel._on_ticket_error("fallo")
    assert panel.create_ticket_btn.isEnabled() is False


def test_license_dialog_close_refreshes_the_vulnerabilities_panel_too():
    # main_window refresca los paneles con botones Pro al cerrar el dialogo
    # de licencia; el panel de vulnerabilidades tiene que estar en esa lista
    # o el boton quedaria bloqueado hasta reiniciar la app.
    from vulnforge.ui.main_window import MainWindow

    source = inspect.getsource(MainWindow._show_license_dialog)
    for panel_name in ("reports_panel", "projects_panel", "vulnerabilities_panel"):
        assert f"self.{panel_name}.refresh_license_state()" in source
