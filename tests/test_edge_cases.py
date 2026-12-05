"""Przypadki brzegowe: brak vaulta, pusty vault, fallback KDF, brak opcjonalnych zależności."""

import argparse
import hashlib
import pathlib
import runpy
import sys

import pytest

import passgen


def ns(**kwargs):
    return argparse.Namespace(**kwargs)


@pytest.fixture(autouse=True)
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "vault.enc"
    monkeypatch.setattr(passgen, "VAULT_PATH", path)
    return path


@pytest.fixture
def no_prompts(monkeypatch):
    """Każde pytanie o hasło lub input() w tych testach oznacza błąd."""
    def boom(*_a, **_k):
        raise AssertionError("nieoczekiwany prompt")

    monkeypatch.setattr("builtins.input", boom)
    monkeypatch.setattr(passgen.getpass, "getpass", boom)


# ── brak vaulta ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "komenda, args",
    [
        (passgen.cmd_rm, ns(label="x")),
        (passgen.cmd_passwd, ns()),
        (passgen.cmd_export, ns(output="out.txt")),
    ],
)
def test_komendy_bez_vaulta_koncza_sie_bledem(komenda, args, no_prompts, capsys):
    with pytest.raises(SystemExit) as exc:
        komenda(args)
    assert exc.value.code == 1
    assert "Vault nie istnieje" in capsys.readouterr().out


def test_ls_pustego_vaulta_nie_listuje_nic(monkeypatch, capsys):
    passgen.save_vault({}, "master")
    monkeypatch.setattr(passgen.getpass, "getpass", lambda *_: "master")
    passgen.cmd_ls(ns())
    wyjscie = capsys.readouterr().out
    assert "Vault jest pusty" in wyjscie
    assert "Łącznie" not in wyjscie


def test_load_vault_bez_pliku_zwraca_pusty_slownik():
    assert passgen.load_vault("cokolwiek") == {}


# ── fallback KDF (PBKDF2, gdy brak argon2-cffi) ─────────────────────────────
@pytest.fixture
def bez_argon2(monkeypatch):
    monkeypatch.setattr(passgen, "HAS_ARGON2", False)
    # moduł importuje hashlib tylko w gałęzi bez argon2
    monkeypatch.setattr(passgen, "hashlib", hashlib, raising=False)


def test_pbkdf2_fallback_daje_klucz_zgodny_z_hashlib(bez_argon2):
    sol = b"s" * passgen.SALT_SIZE
    klucz = passgen.derive_key("master-ąę", sol)
    assert klucz == hashlib.pbkdf2_hmac("sha256", "master-ąę".encode(), sol, 600_000, passgen.KEY_SIZE)
    assert len(klucz) == passgen.KEY_SIZE


def test_pbkdf2_fallback_zalezy_od_hasla_i_soli(bez_argon2):
    sol = b"a" * passgen.SALT_SIZE
    assert passgen.derive_key("x", sol) == passgen.derive_key("x", sol)
    assert passgen.derive_key("x", sol) != passgen.derive_key("y", sol)
    assert passgen.derive_key("x", sol) != passgen.derive_key("x", b"b" * passgen.SALT_SIZE)


def test_vault_szyfrowany_fallbackiem_odszyfrowuje_sie(bez_argon2):
    dane = {"a": {"password": "p", "ts": "2026-01-01 10:00:00", "history": []}}
    assert passgen.decrypt_vault(passgen.encrypt_vault(dane, "pw"), "pw") == dane


def test_kdf_info_nazywa_uzywany_algorytm(monkeypatch):
    monkeypatch.setattr(passgen, "HAS_ARGON2", True)
    assert passgen._kdf_info() == "Argon2id"
    monkeypatch.setattr(passgen, "HAS_ARGON2", False)
    assert "PBKDF2" in passgen._kdf_info()


# ── brak opcjonalnych zależności przy imporcie ──────────────────────────────
@pytest.fixture
def izolowany_import(tmp_path, monkeypatch):
    """Ponowne wykonanie passgen.py nie może dotknąć prawdziwego ~/.config."""
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(sys, "argv", ["passgen"])


def test_import_bez_argon2_wlacza_fallback(izolowany_import, monkeypatch):
    monkeypatch.setitem(sys.modules, "argon2.low_level", None)  # None => ImportError przy imporcie
    globals_ = runpy.run_module("passgen")
    assert globals_["HAS_ARGON2"] is False
    assert "hashlib" in globals_


def test_import_bez_pyperclip_wylacza_schowek(izolowany_import, monkeypatch):
    monkeypatch.setitem(sys.modules, "pyperclip", None)
    assert runpy.run_module("passgen")["HAS_CLIPBOARD"] is False


def test_import_bez_cryptography_konczy_program(izolowany_import, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("passgen")
    assert exc.value.code == 1
    assert "cryptography" in capsys.readouterr().out


def test_uruchomienie_jako_skrypt_wywoluje_main(izolowany_import, monkeypatch, no_prompts, capsys):
    monkeypatch.setattr(sys, "argv", ["passgen", "ls"])
    runpy.run_module("passgen", run_name="__main__")
    assert "Vault jest pusty" in capsys.readouterr().out
