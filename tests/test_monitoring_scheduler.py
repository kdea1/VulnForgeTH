"""Pruebas de core.monitoring.scheduler. Las funciones que hablan con
`schtasks.exe` (create/remove/query/run) solo tienen sentido en
Windows y se prueban aparte verificando el mensaje de error explicito
en otras plataformas; lo que si se prueba siempre es la construccion
del comando y la escritura del script .bat, que no dependen del
sistema operativo."""
from __future__ import annotations

import sys

import pytest

from vulnforge.core.monitoring import scheduler


def test_build_monitor_command_passive_only():
    cmd = scheduler.build_monitor_command(
        __import__("pathlib").Path("C:/proyectos/demo.vfproj"), passive=True, active=False
    )
    assert cmd[0] == sys.executable
    assert "monitor" in cmd
    assert "--passive" in cmd
    assert "--active" not in cmd
    assert "--webhook" not in cmd


def test_build_monitor_command_with_webhook():
    cmd = scheduler.build_monitor_command(
        __import__("pathlib").Path("C:/proyectos/demo.vfproj"),
        passive=True, active=True, webhook="https://hooks.slack.com/x", webhook_format="slack",
    )
    assert "--active" in cmd
    assert "--webhook" in cmd
    assert "https://hooks.slack.com/x" in cmd
    assert "--webhook-format" in cmd
    assert "slack" in cmd


def test_write_monitor_script_creates_bat_file(tmp_path):
    project_path = tmp_path / "demo.vfproj"
    project_path.write_text("", encoding="utf-8")
    script_path = scheduler.write_monitor_script(project_path, passive=True, active=False)
    assert script_path.exists()
    content = script_path.read_text(encoding="utf-8")
    assert "monitor" in content
    assert "--passive" in content
    assert str(scheduler.default_log_path(project_path)) in content


def test_write_monitor_script_with_custom_paths(tmp_path):
    project_path = tmp_path / "demo.vfproj"
    project_path.write_text("", encoding="utf-8")
    custom_script = tmp_path / "custom.bat"
    custom_log = tmp_path / "custom.log"
    result = scheduler.write_monitor_script(
        project_path, script_path=custom_script, log_path=custom_log
    )
    assert result == custom_script
    assert custom_script.exists()
    assert str(custom_log) in custom_script.read_text(encoding="utf-8")


def test_task_name_sanitizes_special_characters():
    name = scheduler._task_name("Mi Proyecto - v2.0!")
    assert name.startswith(scheduler.TASK_PREFIX)
    assert " " not in name
    assert "-" not in name
    assert "!" not in name


@pytest.mark.skipif(sys.platform == "win32", reason="Prueba especifica del comportamiento fuera de Windows")
def test_scheduled_task_functions_explain_windows_only_outside_windows():
    ok, message = scheduler.create_scheduled_task("demo", __import__("pathlib").Path("script.bat"))
    assert ok is False
    assert "windows" in message.lower()

    ok, message = scheduler.remove_scheduled_task("demo")
    assert ok is False

    info = scheduler.query_scheduled_task("demo")
    assert info.exists is False

    ok, message = scheduler.run_scheduled_task_now("demo")
    assert ok is False
