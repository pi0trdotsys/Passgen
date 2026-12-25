"""`pg leaks`: pytanie do Have I Been Pwned z podmienioną siecią. Prawdziwego API testy nie odpytują."""

import http.client
import io
import re
import sys
import urllib.error
import urllib.request

import pytest

import passgen

# hasło i jego SHA-1, wpisane na stałe, żeby test nie powtarzał obliczeń programu
LEAKED = ("qwerty123", "5CEC175B165E3D5E62C9E13CE848EF6FEAC81BFF")
CLEAN = ("zażółć-Test-1", "19548F84241D4237310A187C18F4324E783D746C")

ANSWER = "\r\n".join([
    "0018A45C4D1DEF81644B54AB7F969B88D65:12",
    f"{LEAKED[1][5:]}:3861493",
    f"{CLEAN[1][5:]}:0",  # licznik 0 to dopełnienie odpowiedzi (Add-Padding), nie wyciek
])


class Hibp:
    """Zamiast sieci: zapisuje zapytania i odsyła podaną odpowiedź albo błąd."""

    def __init__(self, answer=ANSWER):
        self.answer, self.requests = answer, []

    def __call__(self, request, timeout=None):
        assert timeout, "bez limitu czasu polecenie mogłoby czekać bez końca"
        self.requests.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return io.BytesIO(self.answer.encode("utf-8"))


@pytest.fixture(autouse=True)
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "vault.enc"
    monkeypatch.setattr(passgen, "VAULT_PATH", path)
    monkeypatch.setattr(passgen.getpass, "getpass", lambda prompt="": "master")
    passgen.save_vault({
        label: {"password": text, "ts": "2026-12-24 12:00:00", "history": []}
        for label, (text, _) in {"github": LEAKED, "bank": CLEAN}.items()
    }, "master")
    return path


@pytest.fixture
def pg(monkeypatch):
    def run(server, *argv):
        monkeypatch.setattr(urllib.request, "urlopen", server)
        monkeypatch.setattr(sys, "argv", ["pg", *argv])
        passgen.main()
    return run


def test_only_five_hash_characters_leave_the_computer(pg):
    server = Hibp()
    pg(server, "leaks")
    assert sorted(r.full_url for r in server.requests) == sorted(
        f"https://api.pwnedpasswords.com/range/{digest[:5]}" for _, digest in (LEAKED, CLEAN)
    )
    for request in server.requests:
        assert request.get_method() == "GET" and request.data is None
        assert dict(request.header_items()) == {"Add-padding": "true"}


def test_reports_leaked_and_clean_labels_without_showing_passwords(pg, capsys, vault_path):
    before = vault_path.read_bytes()
    pg(Hibp(), "leaks")
    out = capsys.readouterr().out
    assert re.search(r"⚠️ +github: w wyciekach 3861493 razy", out)
    assert re.search(r"✅ +bank\n", out)
    assert "Hasła z wycieków: 1 z 2" in out
    assert not [text for pair in (LEAKED, CLEAN) for text in (*pair, pair[1][:5]) if text in out]
    assert vault_path.read_bytes() == before  # tylko odczyt


def test_single_label(pg, capsys):
    server = Hibp()
    pg(server, "leaks", "bank")
    assert len(server.requests) == 1
    assert "Żadnego nie ma w znanych wyciekach" in capsys.readouterr().out


def test_unknown_label_asks_nobody(pg, capsys):
    server = Hibp()
    with pytest.raises(SystemExit) as stop:
        pg(server, "leaks", "nie-ma")
    assert stop.value.code == 1 and server.requests == []
    assert "Brak etykiety 'nie-ma'" in capsys.readouterr().out


@pytest.mark.parametrize("answer", [
    urllib.error.URLError("brak sieci"),
    urllib.error.HTTPError("https://x", 503, "Service Unavailable", {}, None),
    TimeoutError("za długo"),
    http.client.IncompleteRead(b"0018A"),
    "",
    "<html>\r\n<title>Zaloguj się do sieci Wi-Fi</title>\r\n</html>",
    f"{ANSWER}\r\nurwany wiersz",
], ids=["brak-sieci", "503", "limit-czasu", "urwana", "pusta", "strona-www", "smieci"])
def test_failed_check_is_never_reported_as_clean(pg, capsys, answer):
    with pytest.raises(SystemExit) as stop:
        pg(Hibp(answer), "leaks")
    out = capsys.readouterr().out
    assert stop.value.code == 1
    assert "Nie udało się sprawdzić 'bank'" in out and "Niesprawdzone hasła: 2 z 2" in out
    assert "✅" not in out and "Żadnego" not in out


def test_other_commands_stay_offline(pg, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "t")
    server = Hibp(AssertionError("to polecenie nie może pytać sieci"))
    for argv in (["--label", "nowe"], ["get", "github"], ["ls"], ["rm", "bank"]):
        pg(server, *argv)
    assert server.requests == []


def test_empty_vault(pg, capsys):
    passgen.save_vault({}, "master")
    server = Hibp()
    pg(server, "leaks")
    assert server.requests == [] and "Vault jest pusty" in capsys.readouterr().out


def test_english_messages(pg, capsys, monkeypatch):
    monkeypatch.setattr(passgen, "LANGUAGE", "en")
    pg(Hibp(), "leaks")
    out = capsys.readouterr().out
    assert "github: found in leaks 3861493 times" in out and "Leaked passwords: 1 of 2" in out
