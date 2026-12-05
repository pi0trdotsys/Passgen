"""Uprawnienia pliku vaulta, zachowanie git_push bez repozytorium i pełny obieg komend."""

import argparse
import stat
import subprocess
import sys

import pytest

import passgen


@pytest.fixture(autouse=True)
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "vault.enc"
    monkeypatch.setattr(passgen, "VAULT_PATH", path)
    return path


# ── uprawnienia pliku ───────────────────────────────────────────────────────
@pytest.mark.skipif(sys.platform == "win32", reason="tryby POSIX nie mają odpowiednika w NTFS")
def test_saved_vault_is_readable_only_by_owner(vault_path):
    passgen.save_vault({"a": {"password": "x", "ts": "t", "history": []}}, "master")
    assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600


def test_save_vault_creates_missing_parent_directory(vault_path):
    assert not vault_path.parent.exists()
    passgen.save_vault({}, "master")
    assert vault_path.exists()


# ── git_push ────────────────────────────────────────────────────────────────
def test_git_push_does_nothing_without_a_repository(vault_path, monkeypatch):
    vault_path.parent.mkdir(parents=True)

    def boom(*args, **kwargs):
        raise AssertionError(f"git nie powinien być uruchamiany: {args}")

    monkeypatch.setattr(subprocess, "run", boom)
    passgen.git_push("anything")  # bez .git w katalogu vaulta: cicho wraca


def test_git_push_only_checks_status_when_nothing_changed(vault_path, monkeypatch):
    (vault_path.parent / ".git").mkdir(parents=True)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    passgen.git_push("noop")
    assert calls == [["git", "status", "--porcelain"]]


def test_git_push_commits_and_pushes_changes(vault_path, monkeypatch, capsys):
    (vault_path.parent / ".git").mkdir(parents=True)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        out = " M vault.enc\n" if cmd[:2] == ["git", "status"] else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    passgen.git_push("add: x")
    assert [c[1] for c in calls] == ["status", "add", "commit", "push"]
    assert calls[2][-1] == "vault: add: x"
    assert "Zsynchronizowano" in capsys.readouterr().out


def test_git_push_failure_is_reported_but_not_fatal(vault_path, monkeypatch, capsys):
    (vault_path.parent / ".git").mkdir(parents=True)

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=" M vault.enc\n", stderr="")
        if cmd[:2] == ["git", "push"]:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no remote")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    passgen.git_push("x")
    assert "Git push nieudany: no remote" in capsys.readouterr().out


# ── pełny obieg ─────────────────────────────────────────────────────────────
def test_full_lifecycle_generate_get_passwd_rm(monkeypatch, capsys):
    inputs, passwords = [], []
    monkeypatch.setattr("builtins.input", lambda prompt="": inputs.pop(0))
    monkeypatch.setattr(passgen.getpass, "getpass", lambda prompt="": passwords.pop(0))

    def args(**kw):
        return argparse.Namespace(**kw)

    # 1) generowanie do nowego vaulta
    passwords[:] = ["m1", "m1"]
    passgen.cmd_generate(args(length=16, count=1, label="site", no_upper=False, no_digits=False, no_special=False))
    stored = passgen.load_vault("m1")["site"]["password"]
    assert len(stored) == 16

    # 2) odczyt tym samym hasłem
    capsys.readouterr()
    passwords[:] = ["m1"]
    passgen.cmd_get(args(label="site", copy=False))
    assert stored in capsys.readouterr().out

    # 3) zmiana master password: stare przestaje działać, wpis zostaje
    passwords[:] = ["m1", "m2", "m2"]
    passgen.cmd_passwd(args())
    with pytest.raises(SystemExit):
        passgen.load_vault("m1")
    assert passgen.load_vault("m2")["site"]["password"] == stored

    # 4) lista, potem usunięcie i pusty vault
    capsys.readouterr()
    passwords[:] = ["m2"]
    passgen.cmd_ls(args())
    assert "site" in capsys.readouterr().out

    passwords[:] = ["m2"]
    inputs[:] = ["t"]
    passgen.cmd_rm(args(label="site"))
    assert passgen.load_vault("m2") == {}
    assert not inputs and not passwords
