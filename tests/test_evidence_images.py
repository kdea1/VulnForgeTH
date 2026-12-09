"""Pruebas de las capturas de evidencia adjuntas a un hallazgo."""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from vulnforge.core.project_manager import ProjectManager
from vulnforge.core.scanner.finding import Finding


def _tiny_png(color=(255, 0, 0)) -> bytes:
    """Un PNG 1x1 valido, construido a mano (sin depender de Qt/PIL)."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)  # 1x1, 8-bit, RGB
    raw = b"\x00" + bytes(color)
    idat = zlib.compress(raw)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


@pytest.fixture
def project(tmp_path: Path):
    proj = ProjectManager(projects_dir=tmp_path).create_project("Evidencia")
    proj.record_standalone_finding(Finding(
        rule_id="reflected-xss", title="XSS", category="xss", severity="high",
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    ))
    yield proj
    proj.close()


def test_add_list_and_delete_evidence_images(project):
    finding = project.list_findings()[0]
    png = _tiny_png()
    image_id = project.add_evidence_image(finding.id, png, caption="Alert box en pantalla")
    assert image_id is not None

    images = project.list_evidence_images(finding.id)
    assert len(images) == 1
    assert images[0].image_png == png
    assert images[0].caption == "Alert box en pantalla"

    project.delete_evidence_image(image_id)
    assert project.list_evidence_images(finding.id) == []


def test_images_survive_reopening_the_project(tmp_path):
    manager = ProjectManager(projects_dir=tmp_path)
    proj = manager.create_project("Persistente")
    proj.record_standalone_finding(Finding(
        rule_id="reflected-xss", title="XSS", category="xss", severity="high",
        confidence="confirmed", url="http://x.test/", method="GET", evidence="e",
        description="", recommendation="", engine="active",
    ))
    fid = proj.list_findings()[0].id
    proj.add_evidence_image(fid, _tiny_png(), caption="cap")
    path = proj.db.db_path
    proj.close()

    reopened = manager.open_project(path)
    fid2 = reopened.list_findings()[0].id
    assert len(reopened.list_evidence_images(fid2)) == 1
    reopened.close()


def test_adding_to_a_missing_finding_returns_none(project):
    assert project.add_evidence_image(99999, _tiny_png()) is None
