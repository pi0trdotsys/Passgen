"""Dodatkowe testy: uprawnienia pliku vaulta, git sync bez repozytorium, obieg eksport -> import."""

import hashlib
import subprocess
import sys
from argparse import Namespace

import pytest

import passgen


@pytest.fixture(autouse=True)
def isolated_vault(tmp_path, monkeypatch):
    """Vault w katalogu tymczasowym i szybki KDF (prawdziwy Argon2id testuje test_passgen.py)."""
    monkeypatch.setattr(passgen, "VAULT_PATH", tmp_path / "cfg" / "vault.enc")
    monkeypatch.setattr(
        passgen, "derive_key", lambda pwd, salt: hashlib.sha256(salt + pwd.encode()).digest()
    )
    return tmp_path


def feed(monkeypatch, passwords=(), answers=()):
    """Podstawia kolejne odpowiedzi dla getpass (hasła) i input (potwierdzenia)."""
    pwd_queue, ans_queue = list(passwords), list(answers)
    monkeypatch.setattr(passgen.getpass, "getpass", lambda prompt="": pwd_queue.pop(0))
    monkeypatch.setattr("builtins.input", lambda prompt="": ans_queue.pop(0))


@pytest.mark.skipif(sys.platform == "win32", reason="uprawnienia plików POSIX")
def test_vault_file_is_owner_only():
    passgen.save_vault({"a": {"password": "1", "ts": "2026-01-01 10:00:00", "history": []}}, "m")
    assert passgen.VAULT_PATH.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform == "win32", reason="uprawnienia plików POSIX")
def test_resaving_vault_keeps_owner_only_permissions():
    passgen.save_vault({}, "m")
    passgen.VAULT_PATH.chmod(0o644)  # ktoś poluzował uprawnienia
    passgen.save_vault({}, "m")
    assert passgen.VAULT_PATH.stat().st_mode & 0o777 == 0o600


def test_git_push_without_repo_does_not_run_git(monkeypatch):
    passgen.save_vault({}, "m")  # tworzy katalog vaulta, ale bez .git

    def forbidden(*args, **kwargs):
        raise AssertionError("git nie powinien być uruchamiany bez repozytorium")

    monkeypatch.setattr(subprocess, "run", forbidden)
    assert passgen.git_push("test") is None


def test_export_then_import_roundtrip(tmp_path, monkeypatch):
    original = {
        "github": {"password": "gh-pass", "ts": "2026-05-29 14:04:47", "history": []},
        "mail": {"password": "m-pass", "ts": "2026-05-30 09:00:00", "history": []},
    }
    passgen.save_vault(original, "master")

    dump = tmp_path / "export.txt"
    feed(monkeypatch, passwords=["master"], answers=["t"])
    passgen.cmd_export(Namespace(output=str(dump)))

    passgen.VAULT_PATH.unlink()  # zaczynamy od pustego vaulta
    feed(monkeypatch, passwords=["fresh", "fresh"], answers=["t"])  # nowy vault: hasło + potwierdzenie
    passgen.cmd_import(Namespace(file=str(dump)))

    restored = passgen.load_vault("fresh")
    assert restored == original  # hasła i znaczniki czasu przeżywają obieg
