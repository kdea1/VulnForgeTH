"""Integra `vulnforge monitor` (cli.py) con el Programador de Tareas de
Windows, para que el monitoreo continuo corra solo en un horario fijo
sin que el usuario tenga que dejar la app abierta ni usar la terminal
a mano. Antes esto se armaba manualmente con `schtasks` (ver
docs/ROADMAP.md, seccion de monitoreo continuo); este modulo es esa
misma receta, pero invocable desde la UI.

Solo funciona en Windows (usa `schtasks.exe`, que no existe en otras
plataformas) - en cualquier otro sistema las funciones devuelven un
error explicito en vez de fallar o simular que funciono.
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

TASK_PREFIX = "VulnForgeTH_Monitor_"


def _task_name(project_name: str) -> str:
    safe = "".join(c if c.isalnum() else "_" for c in project_name)
    return f"{TASK_PREFIX}{safe}"


@dataclass
class ScheduledTaskInfo:
    exists: bool
    status: str = ""
    next_run: str = ""
    raw: str = ""


def build_monitor_command(
    project_path: Path,
    *,
    passive: bool = True,
    active: bool = False,
    webhook: str = "",
    webhook_format: str = "generic",
) -> list[str]:
    cmd = [sys.executable, "-m", "vulnforge.cli", "monitor", str(project_path)]
    if passive:
        cmd.append("--passive")
    if active:
        cmd.append("--active")
    if webhook:
        cmd += ["--webhook", webhook, "--webhook-format", webhook_format]
    return cmd


def default_script_path(project_path: Path) -> Path:
    return project_path.with_name(f"run_monitor_{project_path.stem}.bat")


def default_log_path(project_path: Path) -> Path:
    return project_path.with_name(f"monitor_{project_path.stem}.log")


def write_monitor_script(
    project_path: Path,
    *,
    passive: bool = True,
    active: bool = False,
    webhook: str = "",
    webhook_format: str = "generic",
    script_path: Path | None = None,
    log_path: Path | None = None,
) -> Path:
    """Escribe el .bat que la tarea programada va a ejecutar. Separado de
    `create_scheduled_task` para que sea testeable sin tocar el
    Programador de Tareas real (schtasks no existe fuera de Windows)."""
    script_path = script_path or default_script_path(project_path)
    log_path = log_path or default_log_path(project_path)
    cmd = build_monitor_command(
        project_path, passive=passive, active=active, webhook=webhook, webhook_format=webhook_format
    )
    quoted = " ".join(f'"{part}"' if " " in part else part for part in cmd)
    script_path.write_text(f'{quoted} >> "{log_path}" 2>&1\r\n', encoding="utf-8")
    return script_path


def create_scheduled_task(
    project_name: str, script_path: Path, *, frequency: str = "DAILY", start_time: str = "03:00",
) -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "El monitoreo programado solo esta disponible en Windows (usa el Programador de Tareas)."
    task_name = _task_name(project_name)
    result = subprocess.run(
        ["schtasks", "/Create", "/TN", task_name, "/TR", str(script_path), "/SC", frequency, "/ST", start_time, "/F"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return False, (result.stderr or result.stdout).strip()
    return True, f"Tarea '{task_name}' creada ({frequency.lower()} a las {start_time})."


def remove_scheduled_task(project_name: str) -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "El monitoreo programado solo esta disponible en Windows."
    task_name = _task_name(project_name)
    result = subprocess.run(
        ["schtasks", "/Delete", "/TN", task_name, "/F"], capture_output=True, text=True,
    )
    if result.returncode != 0:
        return False, (result.stderr or result.stdout).strip()
    return True, f"Tarea '{task_name}' eliminada."


def query_scheduled_task(project_name: str) -> ScheduledTaskInfo:
    if sys.platform != "win32":
        return ScheduledTaskInfo(exists=False)
    task_name = _task_name(project_name)
    result = subprocess.run(
        ["schtasks", "/Query", "/TN", task_name, "/V", "/FO", "LIST"], capture_output=True, text=True,
    )
    if result.returncode != 0:
        return ScheduledTaskInfo(exists=False)
    status = ""
    next_run = ""
    for line in result.stdout.splitlines():
        if line.startswith("Status:"):
            status = line.split(":", 1)[1].strip()
        elif line.startswith("Next Run Time:"):
            next_run = line.split(":", 1)[1].strip()
    return ScheduledTaskInfo(exists=True, status=status, next_run=next_run, raw=result.stdout)


def run_scheduled_task_now(project_name: str) -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "El monitoreo programado solo esta disponible en Windows."
    task_name = _task_name(project_name)
    result = subprocess.run(["schtasks", "/Run", "/TN", task_name], capture_output=True, text=True)
    if result.returncode != 0:
        return False, (result.stderr or result.stdout).strip()
    return True, f"Tarea '{task_name}' disparada manualmente."
