"""Testy generatora haseł i szyfrowania vaulta (bez interakcji z terminalem)."""

import string

import pytest

import passgen

SPECIAL = "!@#$%^&*()-_=+[]{}|;:,.<>?"


# ── generate_password ───────────────────────────────────────────────────────
@pytest.mark.parametrize("length", [8, 16, 64])
def test_generate_password_has_requested_length(length):
    assert len(passgen.generate_password(length, True, True, True)) == length


def test_generate_password_contains_every_enabled_class():
    for _ in range(50):
        pwd = passgen.generate_password(12, True, True, True)
        assert any(c in string.ascii_uppercase for c in pwd)
        assert any(c in string.digits for c in pwd)
        assert any(c in SPECIAL for c in pwd)


def test_generate_password_respects_disabled_classes():
    for _ in range(50):
        pwd = passgen.generate_password(24, False, False, False)
        assert set(pwd) <= set(string.ascii_lowercase)
        pwd = passgen.generate_password(24, True, True, False)
        assert not set(pwd) & set(SPECIAL)


def test_generate_password_is_not_constant():
    assert len({passgen.generate_password(20, True, True, True) for _ in range(20)}) == 20


# ── szyfrowanie ─────────────────────────────────────────────────────────────
VAULT = {"github": {"password": "p@ss-ąę", "ts": "2026-01-01 10:00:00", "history": []}}


def test_encrypt_decrypt_roundtrip_keeps_unicode():
    raw = passgen.encrypt_vault(VAULT, "master-1")
    assert passgen.decrypt_vault(raw, "master-1") == VAULT


def test_encrypted_blob_layout_and_plaintext_not_leaked():
    raw = passgen.encrypt_vault(VAULT, "master-1")
    assert len(raw) > passgen.SALT_SIZE + passgen.NONCE_SIZE
    assert b"github" not in raw and b"p@ss" not in raw


def test_each_encryption_uses_fresh_salt_and_nonce():
    a = passgen.encrypt_vault(VAULT, "master-1")
    b = passgen.encrypt_vault(VAULT, "master-1")
    assert a != b
    assert a[: passgen.SALT_SIZE] != b[: passgen.SALT_SIZE]


def test_wrong_master_password_exits(capsys):
    raw = passgen.encrypt_vault(VAULT, "master-1")
    with pytest.raises(SystemExit) as exc:
        passgen.decrypt_vault(raw, "wrong")
    assert exc.value.code == 1
    assert "Błędne master password" in capsys.readouterr().out


def test_tampered_ciphertext_is_rejected():
    raw = bytearray(passgen.encrypt_vault(VAULT, "master-1"))
    raw[-1] ^= 0x01
    with pytest.raises(SystemExit):
        passgen.decrypt_vault(bytes(raw), "master-1")


# ── vault na dysku ──────────────────────────────────────────────────────────
@pytest.fixture
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "vault.enc"
    monkeypatch.setattr(passgen, "VAULT_PATH", path)
    return path


def test_load_vault_returns_empty_when_missing(vault_path):
    assert not passgen.vault_exists()
    assert passgen.load_vault("anything") == {}


def test_save_and_load_vault(vault_path):
    passgen.save_vault(VAULT, "master-1")
    assert passgen.vault_exists()
    assert passgen.load_vault("master-1") == VAULT


def test_passwd_style_reencryption_invalidates_old_password(vault_path):
    passgen.save_vault(VAULT, "old")
    data = passgen.load_vault("old")
    passgen.save_vault(data, "new")
    assert passgen.load_vault("new") == VAULT
    with pytest.raises(SystemExit):
        passgen.load_vault("old")
