"""Helper OPCIONAL para levantar un objetivo vivo en Docker y esperar a
que este listo, para la fase 2 del harness. Es opcional a proposito: el
harness (`live.py`) funciona contra cualquier base_url accesible; esto
solo automatiza el caso comun de "levantar Juice Shop/DVWA/VAmPI en un
contenedor, correr la validacion, apagarlo".

Si el demonio de Docker no esta corriendo (o Docker no esta instalado),
`docker_available()` devuelve False y el que llama decide saltear - los
tests del harness NO dependen de Docker justamente por esto.
"""
from __future__ import annotations

import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass


def docker_available(timeout_seconds: float = 5.0) -> bool:
    """True solo si el CLI de Docker responde Y el demonio esta corriendo
    (`docker info`). 'docker instalado pero Docker Desktop apagado' -> False."""
    try:
        proc = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=timeout_seconds,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0


def _wait_until_ready(url: str, timeout_seconds: float) -> bool:
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status < 500:
                    return True
        except (urllib.error.HTTPError,) as exc:
            if exc.code < 500:  # 4xx igual significa que el servidor responde
                return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1.0)
    return False


@dataclass
class DockerTarget:
    """Context manager que corre `docker run -d -p host_port:container_port
    image`, espera a que responda, y al salir detiene y elimina el
    contenedor. Usar solo cuando docker_available() es True."""
    image: str
    host_port: int
    container_port: int
    ready_path: str = "/"
    ready_timeout_seconds: float = 90.0
    _container_id: str | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.host_port}"

    def __enter__(self) -> "DockerTarget":
        proc = subprocess.run(
            ["docker", "run", "-d", "--rm", "-p", f"{self.host_port}:{self.container_port}", self.image],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"no se pudo iniciar el contenedor {self.image}: {proc.stderr.strip()}")
        self._container_id = proc.stdout.strip()
        if not _wait_until_ready(self.base_url + self.ready_path, self.ready_timeout_seconds):
            self.__exit__(None, None, None)
            raise RuntimeError(f"el objetivo {self.image} no respondio a tiempo en {self.base_url}")
        return self

    def __exit__(self, *_exc) -> None:
        if self._container_id:
            subprocess.run(["docker", "stop", self._container_id], capture_output=True, timeout=60)
            self._container_id = None
