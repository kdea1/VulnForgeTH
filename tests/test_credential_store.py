"""Pruebas del almacen cifrado de credenciales de integraciones."""
from __future__ import annotations

from pathlib import Path

from vulnforge.core.integrations.credential_store import CredentialStore


def _store(tmp_path: Path) -> CredentialStore:
    return CredentialStore(store_path=tmp_path / "i.enc", key_path=tmp_path / "k.key")


def test_set_and_get_roundtrip(tmp_path):
    store = _store(tmp_path)
    store.set("github", {"token": "ghp_secreto123", "repo": "owner/repo"})
    assert store.get("github") == {"token": "ghp_secreto123", "repo": "owner/repo"}


def test_file_on_disk_is_actually_encrypted_not_plaintext(tmp_path):
    store = _store(tmp_path)
    store.set("jira", {"api_token": "token-super-secreto"})
    raw = (tmp_path / "i.enc").read_bytes()
    assert b"token-super-secreto" not in raw


def test_missing_integration_returns_none(tmp_path):
    assert _store(tmp_path).get("nope") is None


def test_delete_removes_only_that_integration(tmp_path):
    store = _store(tmp_path)
    store.set("github", {"token": "a"})
    store.set("jira", {"api_token": "b"})
    store.delete("github")
    assert store.get("github") is None
    assert store.get("jira") == {"api_token": "b"}


def test_a_second_store_instance_with_the_same_paths_reads_the_same_data(tmp_path):
    _store(tmp_path).set("github", {"token": "x"})
    assert _store(tmp_path).get("github") == {"token": "x"}


def test_corrupt_file_is_treated_as_empty_not_a_crash(tmp_path):
    store = _store(tmp_path)
    store.store_path.parent.mkdir(parents=True, exist_ok=True)
    store.store_path.write_bytes(b"esto no es un token Fernet valido")
    assert store.names() == []


def test_key_file_is_reused_across_instances(tmp_path):
    key_path = tmp_path / "k.key"
    CredentialStore(store_path=tmp_path / "i.enc", key_path=key_path).set("x", {"a": 1})
    key1 = key_path.read_bytes()
    CredentialStore(store_path=tmp_path / "i.enc", key_path=key_path).get("x")
    assert key_path.read_bytes() == key1  # no se regenero la clave
