"""Testy komend CLI z podmienionymi input() i getpass (bez terminala i bez prawdziwego vaulta)."""

import argparse
import sys
from types import SimpleNamespace

import pytest

import passgen

TS = "2026-01-01 10:00:00"


def entry(password, ts=TS, history=None):
    return {"password": password, "ts": ts, "history": history or []}


def ns(**kwargs):
    return argparse.Namespace(**kwargs)


class Terminal:
    """Kolejki odpowiedzi na input() i getpass.getpass()."""

    def __init__(self, monkeypatch):
        self.inputs, self.passwords = [], []
        monkeypatch.setattr("builtins.input", self._input)
        monkeypatch.setattr(passgen.getpass, "getpass", self._getpass)

    def _input(self, prompt=""):
        assert self.inputs, f"nieoczekiwane pytanie input(): {prompt!r}"
        return self.inputs.pop(0)

    def _getpass(self, prompt=""):
        assert self.passwords, f"nieoczekiwane pytanie o hasło: {prompt!r}"
        return self.passwords.pop(0)

    def done(self):
        assert not self.inputs and not self.passwords, "nie wszystkie odpowiedzi zostały zużyte"


@pytest.fixture
def term(monkeypatch):
    return Terminal(monkeypatch)


@pytest.fixture(autouse=True)
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "vault.enc"
    monkeypatch.setattr(passgen, "VAULT_PATH", path)
    return path


def gen_args(**over):
    base = dict(length=12, count=1, label="", no_upper=False, no_digits=False, no_special=False)
    base.update(over)
    return ns(**base)


# ── generowanie ─────────────────────────────────────────────────────────────
def test_generate_creates_vault_with_labels(term):
    term.passwords = ["master", "master"]  # nowy vault: hasło + potwierdzenie
    passgen.cmd_generate(gen_args(count=2, label="srv"))
    term.done()
    vault = passgen.load_vault("master")
    assert set(vault) == {"srv_1", "srv_2"}
    assert all(len(v["password"]) == 12 and v["history"] == [] for v in vault.values())


def test_generate_asks_for_labels_and_defaults_empty_ones(term):
    term.inputs = ["", "mail"]
    term.passwords = ["master", "master"]
    passgen.cmd_generate(gen_args(count=2))
    term.done()
    assert set(passgen.load_vault("master")) == {"haslo_1", "mail"}


def test_generate_keeps_history_when_label_exists(term):
    term.passwords = ["master", "master"]
    passgen.cmd_generate(gen_args(label="x"))
    first = passgen.load_vault("master")["x"]["password"]
    term.passwords = ["master"]  # vault już istnieje: bez potwierdzenia
    passgen.cmd_generate(gen_args(label="x"))
    term.done()
    current = passgen.load_vault("master")["x"]
    assert current["password"] != first
    assert [h["password"] for h in current["history"]] == [first]


def test_generate_rejects_mismatched_confirmation(term, vault_path):
    term.passwords = ["master", "different"]
    with pytest.raises(SystemExit):
        passgen.cmd_generate(gen_args(label="x"))
    assert not vault_path.exists()


def test_generate_rejects_empty_master_password(term):
    term.passwords = [""]
    with pytest.raises(SystemExit):
        passgen.cmd_generate(gen_args(label="x"))


# ── get ─────────────────────────────────────────────────────────────────────
@pytest.fixture
def seeded():
    passgen.save_vault({"github": entry("gh-secret"), "gitlab": entry("gl-secret"), "mail": entry("ml-secret")}, "master")


def test_get_exact_label_prints_password(term, seeded, capsys):
    term.passwords = ["master"]
    passgen.cmd_get(ns(label="mail", copy=False))
    assert "ml-secret" in capsys.readouterr().out


def test_get_fuzzy_unique_match(term, seeded, capsys):
    term.passwords = ["master"]
    passgen.cmd_get(ns(label="MAI", copy=False))
    out = capsys.readouterr().out
    assert "Znaleziono: mail" in out and "ml-secret" in out


def test_get_ambiguous_match_lists_candidates_without_password(term, seeded, capsys):
    term.passwords = ["master"]
    with pytest.raises(SystemExit) as exc:
        passgen.cmd_get(ns(label="git", copy=False))
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "github" in out and "gitlab" in out and "secret" not in out


def test_get_unknown_label_exits_with_error(term, seeded, capsys):
    term.passwords = ["master"]
    with pytest.raises(SystemExit) as exc:
        passgen.cmd_get(ns(label="nothing", copy=False))
    assert exc.value.code == 1
    assert "Brak etykiety" in capsys.readouterr().out


def test_get_without_vault_exits(term, capsys):
    with pytest.raises(SystemExit) as exc:
        passgen.cmd_get(ns(label="x", copy=False))
    assert exc.value.code == 1
    assert "Vault nie istnieje" in capsys.readouterr().out


def test_get_copies_to_clipboard(term, seeded, monkeypatch):
    copied = []
    monkeypatch.setattr(passgen, "HAS_CLIPBOARD", True)
    monkeypatch.setattr(passgen, "pyperclip", SimpleNamespace(copy=copied.append), raising=False)
    term.passwords = ["master"]
    passgen.cmd_get(ns(label="mail", copy=True))
    assert copied == ["ml-secret"]


def test_get_warns_when_clipboard_library_missing(term, seeded, monkeypatch, capsys):
    monkeypatch.setattr(passgen, "HAS_CLIPBOARD", False)
    term.passwords = ["master"]
    passgen.cmd_get(ns(label="mail", copy=True))
    assert "pyperclip" in capsys.readouterr().out


# ── ls ──────────────────────────────────────────────────────────────────────
def test_ls_without_vault(term, capsys):
    passgen.cmd_ls(ns())
    assert "Vault jest pusty" in capsys.readouterr().out


def test_ls_lists_sorted_labels_with_version_counts(term, capsys):
    passgen.save_vault({"b": entry("1", history=[{"password": "0", "ts": TS}]), "a": entry("2")}, "master")
    term.passwords = ["master"]
    passgen.cmd_ls(ns())
    out = capsys.readouterr().out
    assert out.index("  a ") < out.index("  b ")
    assert "Łącznie: 2 wpisów" in out


# ── rm ──────────────────────────────────────────────────────────────────────
def test_rm_deletes_after_confirmation(term, seeded):
    term.passwords = ["master"]
    term.inputs = ["t"]
    passgen.cmd_rm(ns(label="mail"))
    assert "mail" not in passgen.load_vault("master")


@pytest.mark.parametrize("answer", ["", "n", "nie"])
def test_rm_cancelled_keeps_entry(term, seeded, answer):
    term.passwords = ["master"]
    term.inputs = [answer]
    passgen.cmd_rm(ns(label="mail"))
    assert "mail" in passgen.load_vault("master")


def test_rm_unknown_label_exits(term, seeded):
    term.passwords = ["master"]
    with pytest.raises(SystemExit):
        passgen.cmd_rm(ns(label="nothing"))


# ── passwd ──────────────────────────────────────────────────────────────────
def test_passwd_changes_master_password(term, seeded):
    term.passwords = ["master", "new-master", "new-master"]
    passgen.cmd_passwd(ns())
    term.done()
    assert passgen.load_vault("new-master")["mail"]["password"] == "ml-secret"
    with pytest.raises(SystemExit):
        passgen.load_vault("master")


def test_passwd_rejects_same_password(term, seeded):
    term.passwords = ["master", "master", "master"]
    with pytest.raises(SystemExit):
        passgen.cmd_passwd(ns())
    assert passgen.load_vault("master")["mail"]["password"] == "ml-secret"


def test_passwd_rejects_wrong_current_password(term, seeded):
    term.passwords = ["wrong"]
    with pytest.raises(SystemExit):
        passgen.cmd_passwd(ns())


# ── import ──────────────────────────────────────────────────────────────────
IMPORT_TEXT = (
    "[2026-05-29 14:04:47]  github:  gh-pass\n"
    "\n"
    "this line is garbage\n"
    "[2026-05-30 09:00:00]  mail:  ml: with colon\n"
)


def test_import_adds_entries_and_skips_bad_lines(term, tmp_path, capsys):
    src = tmp_path / "passwords.txt"
    src.write_text(IMPORT_TEXT, encoding="utf-8")
    term.inputs = ["t"]
    term.passwords = ["master", "master"]
    passgen.cmd_import(ns(file=str(src)))
    vault = passgen.load_vault("master")
    assert vault["github"] == entry("gh-pass", ts="2026-05-29 14:04:47")
    assert vault["mail"]["password"] == "ml: with colon"  # dzieli tylko na pierwszym ':'
    assert "Pominięto linię" in capsys.readouterr().out


def test_import_existing_label_goes_to_history(term, tmp_path):
    passgen.save_vault({"github": entry("old")}, "master")
    src = tmp_path / "passwords.txt"
    src.write_text("[2026-05-29 14:04:47]  github:  newer\n", encoding="utf-8")
    term.inputs = ["t"]
    term.passwords = ["master"]
    passgen.cmd_import(ns(file=str(src)))
    stored = passgen.load_vault("master")["github"]
    assert stored["password"] == "old"
    assert [h["password"] for h in stored["history"]] == ["newer"]


def test_import_declined_creates_no_vault(term, tmp_path, vault_path):
    src = tmp_path / "passwords.txt"
    src.write_text(IMPORT_TEXT, encoding="utf-8")
    term.inputs = ["n"]
    passgen.cmd_import(ns(file=str(src)))
    assert not vault_path.exists()


def test_import_missing_file_exits(term, tmp_path):
    with pytest.raises(SystemExit):
        passgen.cmd_import(ns(file=str(tmp_path / "nope.txt")))


# ── export ──────────────────────────────────────────────────────────────────
def test_export_writes_sorted_plaintext(term, seeded, tmp_path):
    out = tmp_path / "out.txt"
    term.inputs = ["t"]
    term.passwords = ["master"]
    passgen.cmd_export(ns(output=str(out)))
    lines = out.read_text(encoding="utf-8").splitlines()
    assert [ln.split("]")[1].split(":")[0].strip() for ln in lines] == ["github", "gitlab", "mail"]
    assert lines[2].endswith("ml-secret")


def test_export_declined_writes_nothing(term, seeded, tmp_path):
    out = tmp_path / "out.txt"
    term.inputs = ["n"]
    passgen.cmd_export(ns(output=str(out)))
    assert not out.exists()


# ── main() ──────────────────────────────────────────────────────────────────
def test_main_rejects_too_short_length(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["pg", "-l", "4"])
    passgen.main()
    assert "Minimalna długość to 8" in capsys.readouterr().out


def test_main_routes_ls_command(term, monkeypatch, capsys):
    passgen.save_vault({"solo": entry("pw")}, "master")
    term.passwords = ["master"]
    monkeypatch.setattr(sys, "argv", ["pg", "ls"])
    passgen.main()
    assert "solo" in capsys.readouterr().out


def test_main_generates_by_default(term, monkeypatch):
    term.passwords = ["master", "master"]
    monkeypatch.setattr(sys, "argv", ["pg", "-l", "10", "--label", "cli", "--no-special"])
    passgen.main()
    stored = passgen.load_vault("master")["cli"]["password"]
    assert len(stored) == 10 and not set(stored) & set("!@#$%^&*()-_=+[]{}|;:,.<>?")
