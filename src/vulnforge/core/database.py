"""Capa de persistencia: fabrica de engine/session de SQLAlchemy.

Cada proyecto es un archivo SQLite independiente (projects/<nombre>.vfproj),
de forma que abrir/cerrar/exportar un proyecto es tan simple como mover
un archivo. No se ejecuta codigo al abrir un proyecto: solo se leen filas.
"""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from vulnforge.core.models import Base

DEFAULT_PROJECTS_DIR = Path.home() / ".vulnforge" / "projects"


def ensure_projects_dir(directory: Path = DEFAULT_PROJECTS_DIR) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    return directory


class Database:
    """Envuelve un engine SQLite para un unico archivo de proyecto."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        # check_same_thread=False: la UI y las tareas async comparten engine,
        # pero cada operacion abre su propia Session (no se comparten entre hilos).
        self.engine = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False},
        )
        self.SessionLocal: sessionmaker[Session] = sessionmaker(
            bind=self.engine, expire_on_commit=False
        )
        Base.metadata.create_all(self.engine)

    def session(self) -> Session:
        return self.SessionLocal()

    def close(self) -> None:
        self.engine.dispose()
