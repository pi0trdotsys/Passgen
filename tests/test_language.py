"""Każdy komunikat jest po polsku i po angielsku, a wybór języka idzie za systemem."""
import ast
import re
from pathlib import Path

import pytest

import passgen


def test_polish_text_stands_only_next_to_english():
    tree = ast.parse(Path(passgen.__file__).read_text(encoding="utf-8"))
    pairs = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "tr"]
    assert len(pairs) > 40 and all(len(n.args) == 2 for n in pairs)
    allowed = {id(x) for n in pairs for x in ast.walk(n)}
    for n in ast.walk(tree):  # opisy funkcji czyta tylko programista
        if isinstance(n, (ast.Module, ast.FunctionDef)) and ast.get_docstring(n):
            allowed.add(id(n.body[0].value))
    texts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in allowed]
    assert [t for t in texts if re.search("[ąćęłńóśźż]", t, re.I)] == []


def test_english_side_has_no_polish():
    tree = ast.parse(Path(passgen.__file__).read_text(encoding="utf-8"))
    english = [n.args[1] for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "tr"]
    texts = [x.value for n in english for x in ast.walk(n) if isinstance(x, ast.Constant) and isinstance(x.value, str)]
    assert [t for t in texts if re.search("[ąćęłńóśźż]", t, re.I)] == []


@pytest.mark.parametrize(("env", "expected"), [
    ({"LANG": "pl_PL.UTF-8"}, "pl"),
    ({"LANG": "de_DE.UTF-8"}, "en"),
    ({"LANG": "pl_PL.UTF-8", "LC_ALL": "en_US.UTF-8"}, "en"),
    ({"LANG": "en_US.UTF-8", "PASSGEN_LANG": "pl"}, "pl"),
])
def test_language_follows_the_system(monkeypatch, env, expected):
    for name in ("PASSGEN_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert passgen.system_language() == expected


def test_list_in_english(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(passgen, "LANGUAGE", "en")
    monkeypatch.setattr(passgen, "VAULT_PATH", tmp_path / "vault.enc")
    monkeypatch.setattr("getpass.getpass", lambda prompt: "master-for-test")
    passgen.save_vault({"bank": {"password": "x", "ts": "2026-12-24 10:00:00", "history": []}}, "master-for-test")
    passgen.cmd_ls(None)
    out = capsys.readouterr().out
    assert "Label" in out and "Total: 1 entry" in out
