"""Bezpieczny zapis vaulta, odczyt obiema metodami KDF i prawdziwy wynik synchronizacji z gitem.

Wszystko na sztucznym vaulcie w katalogu tymczasowym."""

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import passgen

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="mechanizmy POSIX")


def entry(password):
    return {"password": password, "ts": "2026-01-01 10:00:00", "history": []}


OLD = {"mail": entry("stare-haslo")}
NEW = {"mail": entry("nowe-haslo"), "bank": entry("drugie-haslo")}


@pytest.fixture(autouse=True)
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "vault.enc"
    monkeypatch.setattr(passgen, "VAULT_PATH", path)
    return path


def backup_of(path):
    return path.with_name("vault.enc.bak")


# ── przerwany zapis ─────────────────────────────────────────────────────────
SAVE_ON_FULL_DISK = """
import json, pathlib, resource, sys
import passgen
passgen.VAULT_PATH = pathlib.Path(sys.argv[1])
hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[2]), hard))   # dalej zapis urywa sie jak na pelnym dysku
passgen.save_vault(json.loads(sys.argv[3]), "master")
"""


def save_on_full_disk(path, data, limit):
    import json

    root = str(Path(passgen.__file__).resolve().parent)
    return subprocess.run(
        [sys.executable, "-c", SAVE_ON_FULL_DISK, str(path), str(limit), json.dumps(data)],
        cwd=root, capture_output=True, text=True, env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )


@posix_only
@pytest.mark.parametrize("limit", [0, 40, 150])
def test_interrupted_write_keeps_previous_vault(vault_path, limit):
    passgen.save_vault(OLD, "master")
    before = vault_path.read_bytes()
    result = save_on_full_disk(vault_path, NEW, limit)
    assert result.returncode != 0
    assert vault_path.read_bytes() == before
    assert passgen.load_vault("master") == OLD


@posix_only
def test_interrupted_write_is_explained_and_leaves_no_partial_files(vault_path):
    passgen.save_vault(OLD, "master")
    result = save_on_full_disk(vault_path, NEW, 40)
    assert "Nie zapisano vault" in result.stdout
    assert "Traceback" not in result.stderr
    assert [p.name for p in vault_path.parent.iterdir()] == ["vault.enc"]


def test_crash_just_before_the_swap_keeps_previous_vault(vault_path, monkeypatch):
    passgen.save_vault(OLD, "master")
    real_replace = os.replace

    def crash(src, dst):
        if Path(dst).name == "vault.enc":
            raise KeyboardInterrupt
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(KeyboardInterrupt):
        passgen.save_vault(NEW, "master")
    assert passgen.load_vault("master") == OLD
    assert not [p.name for p in vault_path.parent.iterdir() if p.name.endswith(".tmp")]


def test_new_content_is_synced_to_disk_before_the_swap(vault_path, monkeypatch):
    passgen.save_vault(OLD, "master")
    events = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda fd: (events.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(os, "replace", lambda a, b: (events.append(Path(b).name), real_replace(a, b))[1])
    passgen.save_vault(NEW, "master")
    assert events.index("vault.enc.bak") < events.index("vault.enc")
    assert events[events.index("vault.enc") - 1] == "fsync"


# ── kopia poprzedniej wersji ────────────────────────────────────────────────
def test_previous_version_is_kept_as_backup(vault_path):
    passgen.save_vault(OLD, "master")
    assert not backup_of(vault_path).exists()  # pierwszy zapis: nie ma czego kopiować
    first = vault_path.read_bytes()
    passgen.save_vault(NEW, "master")
    assert backup_of(vault_path).read_bytes() == first
    assert passgen.decrypt_vault(first, "master") == OLD
    assert passgen.load_vault("master") == NEW


@posix_only
def test_vault_and_backup_are_owner_only_even_with_loose_umask(vault_path):
    old_umask = os.umask(0)
    try:
        passgen.save_vault(OLD, "master")
        vault_path.chmod(0o644)  # ktoś poluzował uprawnienia
        passgen.save_vault(NEW, "master")
    finally:
        os.umask(old_umask)
    assert vault_path.stat().st_mode & 0o777 == 0o600
    assert backup_of(vault_path).stat().st_mode & 0o777 == 0o600


def test_old_master_password_does_not_open_backup_after_passwd(vault_path, monkeypatch):
    passgen.save_vault(OLD, "stare")
    passgen.save_vault(NEW, "stare")  # .bak istnieje i otwiera się starym hasłem
    answers = ["stare", "nowe", "nowe"]
    monkeypatch.setattr(passgen.getpass, "getpass", lambda prompt="": answers.pop(0))
    passgen.cmd_passwd(argparse.Namespace())
    backup = backup_of(vault_path).read_bytes()
    assert passgen.decrypt_vault(backup, "nowe") == NEW
    with pytest.raises(SystemExit):
        passgen.decrypt_vault(backup, "stare")


@posix_only
def test_symlinked_vault_stays_a_symlink(vault_path, tmp_path):
    real = tmp_path / "repo" / "vault.enc"
    real.parent.mkdir()
    vault_path.parent.mkdir(parents=True)
    vault_path.symlink_to(real)
    passgen.save_vault(OLD, "master")
    passgen.save_vault(NEW, "master")
    assert vault_path.is_symlink()
    assert passgen.decrypt_vault(real.read_bytes(), "master") == NEW


@pytest.mark.parametrize("content", [b"", b"x" * 20, b"x" * 50])
def test_truncated_vault_is_reported_with_backup_location(vault_path, content, capsys):
    passgen.save_vault(OLD, "master")
    passgen.save_vault(NEW, "master")
    vault_path.write_bytes(content)  # tak wyglądał plik po przerwanym zapisie w starej wersji
    with pytest.raises(SystemExit) as exc:
        passgen.load_vault("master")
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "uszkodzony vault" in out and str(backup_of(vault_path)) in out


# ── metoda wyliczania klucza ────────────────────────────────────────────────
def without_argon2(monkeypatch):
    monkeypatch.setattr(passgen, "HAS_ARGON2", False)
    monkeypatch.setattr(passgen, "hashlib", hashlib, raising=False)


def test_vault_saved_without_argon2_opens_after_installing_it(monkeypatch, capsys):
    with monkeypatch.context() as m:
        without_argon2(m)
        passgen.save_vault(OLD, "master")
    assert passgen.HAS_ARGON2
    assert passgen.load_vault("master") == OLD
    with pytest.raises(SystemExit):
        passgen.load_vault("zle-haslo")
    assert "Błędne master password" in capsys.readouterr().out


def test_missing_argon2_is_named_as_possible_reason(monkeypatch, capsys):
    passgen.save_vault(OLD, "master")
    without_argon2(monkeypatch)
    with pytest.raises(SystemExit):
        passgen.load_vault("master")
    assert "argon2-cffi" in capsys.readouterr().out


def test_file_format_is_unchanged(vault_path):
    """sól (32) + nonce (12) + AES-256-GCM, klucz z Argon2id t=3, m=64 MB, p=4: tak czytają go też inne programy."""
    import json

    passgen.save_vault(NEW, "master-ąę")
    raw = vault_path.read_bytes()
    key = hash_secret_raw("master-ąę".encode(), raw[:32], 3, 65536, 4, 32, Type.ID)
    plaintext = AESGCM(key).decrypt(raw[32:44], raw[44:], None)
    assert plaintext == json.dumps(NEW, ensure_ascii=False).encode()


# ── synchronizacja z gitem ──────────────────────────────────────────────────
@pytest.fixture
def repo(vault_path, tmp_path, monkeypatch):
    """Prawdziwe repozytorium z vaultem i lokalnym „GitHubem”, bez ustawień gita użytkownika."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    remote = tmp_path / "remote.git"
    work = vault_path.parent
    work.mkdir(parents=True)

    def git(*args, cwd=work):
        done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout

    git("init", "-q", "--bare", str(remote), cwd=tmp_path)
    git("init", "-q")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    git("remote", "add", "origin", str(remote))
    git("commit", "-q", "--allow-empty", "-m", "start")
    git("push", "-q", "-u", "origin", "HEAD")
    return git


def test_sync_pushes_only_the_vault(repo, vault_path, capsys):
    passgen.save_vault(OLD, "master")
    passgen.save_vault(NEW, "master")  # obok leży już vault.enc.bak
    passgen.git_push("add: mail")
    assert "Zsynchronizowano" in capsys.readouterr().out
    assert repo("ls-tree", "--name-only", "@{upstream}").split() == ["vault.enc"]
    assert repo("status", "--porcelain", "-b").splitlines()[0].count("ahead") == 0


def test_backup_alone_is_not_a_change_to_sync(repo, vault_path, capsys):
    passgen.save_vault(OLD, "master")
    passgen.git_push("add: mail")
    capsys.readouterr()
    backup_of(vault_path).write_bytes(b"kopia")
    passgen.git_push("nic nowego")
    assert capsys.readouterr().out == ""


@posix_only
def test_rejected_commit_is_not_reported_as_synchronized(repo, vault_path, capsys):
    hook = vault_path.parent / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho 'odmowa z hooka' >&2\nexit 1\n")
    hook.chmod(0o755)
    passgen.save_vault(OLD, "master")
    passgen.git_push("add: mail")
    out = capsys.readouterr().out
    assert "Zsynchronizowano" not in out
    assert "Git commit nieudany: odmowa z hooka" in out


@pytest.mark.parametrize("step", ["status", "add", "commit", "push"])
def test_failure_of_any_git_step_is_reported(vault_path, monkeypatch, capsys, step):
    (vault_path.parent / ".git").mkdir(parents=True)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd[1])
        failed = cmd[1] == step
        out = " M vault.enc\n" if cmd[1] == "status" and not failed else ""
        return subprocess.CompletedProcess(cmd, int(failed), stdout=out, stderr="powód" if failed else "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    passgen.git_push("x")
    out = capsys.readouterr().out
    assert f"Git {step} nieudany: powód" in out
    assert "Zsynchronizowano" not in out
    assert calls[-1] == step  # po błędzie nie idziemy dalej


def test_missing_git_does_not_crash_after_saving(vault_path, monkeypatch, capsys):
    (vault_path.parent / ".git").mkdir(parents=True)

    def no_git(cmd, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "git")

    monkeypatch.setattr(subprocess, "run", no_git)
    passgen.git_push("x")
    assert "Git status nieudany" in capsys.readouterr().out
