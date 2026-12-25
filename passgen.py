#!/usr/bin/env python3
"""
passgen.py — terminalowy generator i menedżer haseł
Przechowuje hasła w zaszyfrowanym vault (AES-256-GCM + Argon2id)

Użycie:
  pg                        # generuj hasło (interaktywnie)
  pg -n 3 -l 24             # 3 hasła po 24 znaki
  pg get <label>            # pobierz hasło
  pg get <label> -c         # skopiuj do schowka
  pg ls                     # lista etykiet
  pg rm <label>             # usuń wpis
  pg passwd                 # zmień master password
  pg leaks [label]          # sprawdź w Have I Been Pwned, czy hasła wyciekły (internet)
  pg import passwords.txt   # importuj z plaintext (migracja)
  pg export                 # wyeksportuj wszystko (plaintext, ostrożnie)

Wymagania:
  pip install cryptography argon2-cffi pyperclip
"""

import secrets
import string
import argparse
import contextlib
import hashlib
import os
import sys
import json
import locale
import getpass
import tempfile
from datetime import datetime
from pathlib import Path

# ── Język ────────────────────────────────────────────────────────────────────
def system_language() -> str:
    """Polski w polskim systemie, w każdym innym angielski. PASSGEN_LANG=pl albo en ma pierwszeństwo."""
    for name in ("PASSGEN_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        if os.environ.get(name):
            return "pl" if os.environ[name].lower().startswith("pl") else "en"
    return "pl" if (locale.getlocale()[0] or "").lower().startswith(("pl", "polish")) else "en"


LANGUAGE = system_language()


def tr(pl: str, en: str) -> str:
    """Tekst dla użytkownika w obu językach."""
    return pl if LANGUAGE == "pl" else en


def entries_en(n: int) -> str:
    return "1 entry" if n == 1 else f"{n} entries"


# ── Opcjonalne zależności ────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    print(tr("Brak biblioteki 'cryptography'. Zainstaluj: pip install cryptography", "The 'cryptography' library is missing. Install it: pip install cryptography"))
    sys.exit(1)

try:
    from argon2.low_level import hash_secret_raw, Type
    HAS_ARGON2 = True
except ImportError:
    HAS_ARGON2 = False

try:
    import pyperclip
    HAS_CLIPBOARD = True
except ImportError:
    HAS_CLIPBOARD = False

# ── Stałe ───────────────────────────────────────────────────────────────────
VAULT_PATH = Path.home() / ".config" / "passgen" / "vault.enc"
SALT_SIZE  = 32
NONCE_SIZE = 12
TAG_SIZE   = 16  # znacznik AES-GCM na końcu pliku
KEY_SIZE   = 32  # 256 bit

# ── Klucz z master password ─────────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    pwd_bytes = password.encode("utf-8")
    if HAS_ARGON2:
        return hash_secret_raw(
            secret=pwd_bytes,
            salt=salt,
            time_cost=3,
            memory_cost=65536,  # 64 MB
            parallelism=4,
            hash_len=KEY_SIZE,
            type=Type.ID,
        )
    return derive_key_pbkdf2(password, salt)

def derive_key_pbkdf2(password: str, salt: bytes) -> bytes:
    # Fallback: PBKDF2 (słabszy, ale lepszy niż nic)
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000, KEY_SIZE)

def _kdf_info() -> str:
    return "Argon2id" if HAS_ARGON2 else tr("PBKDF2-SHA256 (zainstaluj argon2-cffi dla lepszego bezpieczeństwa)", "PBKDF2-SHA256 (install argon2-cffi for better security)")

# ── Szyfrowanie / deszyfrowanie ──────────────────────────────────────────────
def encrypt_vault(data: dict, password: str) -> bytes:
    salt  = secrets.token_bytes(SALT_SIZE)
    key   = derive_key(password, salt)
    nonce = secrets.token_bytes(NONCE_SIZE)
    aesgcm = AESGCM(key)
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return salt + nonce + ciphertext

def decrypt_vault(raw: bytes, password: str) -> dict:
    salt       = raw[:SALT_SIZE]
    nonce      = raw[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = raw[SALT_SIZE + NONCE_SIZE:]
    # Plik nie mówi, czym wyliczono klucz: vault zapisany bez argon2-cffi ma klucz z PBKDF2
    methods = [derive_key, derive_key_pbkdf2] if HAS_ARGON2 else [derive_key]
    if len(ciphertext) < TAG_SIZE:
        methods = []  # plik ucięty, żadne hasło go nie otworzy
    for derive in methods:
        try:
            plaintext = AESGCM(derive(password, salt)).decrypt(nonce, ciphertext, None)
        except InvalidTag:
            continue
        return json.loads(plaintext.decode("utf-8"))
    print(tr("❌  Błędne master password lub uszkodzony vault.", "❌  Wrong master password or damaged vault."))
    if not HAS_ARGON2:
        print(tr("    Jeśli hasło jest dobre, vault mógł powstać z Argon2id: pip install argon2-cffi", "    If the password is right, the vault may need Argon2id: pip install argon2-cffi"))
    if backup_path().exists():
        print(tr(f"    Poprzednia wersja vaulta: {backup_path()}", f"    Previous version of the vault: {backup_path()}"))
    sys.exit(1)

# ── Vault I/O ────────────────────────────────────────────────────────────────
def load_vault(password: str) -> dict:
    if not VAULT_PATH.exists():
        return {}
    raw = VAULT_PATH.read_bytes()
    return decrypt_vault(raw, password)

def backup_path() -> Path:
    """Kopia poprzedniej wersji, obok prawdziwego pliku (VAULT_PATH może być dowiązaniem)."""
    real = Path(os.path.realpath(VAULT_PATH))
    return real.with_name(real.name + ".bak")

def _write_private(path: Path, content: bytes) -> None:
    """Podmień plik w całości albo wcale. Prawa 0600 ma od początku, bo tak tworzy go mkstemp."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:  # także Ctrl+C
        Path(tmp).unlink(missing_ok=True)
        raise
    with contextlib.suppress(OSError):  # utrwal też samą podmianę; gdzie się nie da (Windows), plik i tak już jest nowy
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

def save_vault(data: dict, password: str) -> None:
    real = Path(os.path.realpath(VAULT_PATH))
    content = encrypt_vault(data, password)
    try:
        real.parent.mkdir(parents=True, exist_ok=True)
        if real.exists():
            _write_private(backup_path(), real.read_bytes())
        _write_private(real, content)
    except OSError as e:
        print(tr(f"❌  Nie zapisano vault: {e}", f"❌  The vault was not saved: {e}"))
        print(tr("    Zmiany przepadły, poprzednia wersja jest nienaruszona.", "    The changes are lost, the previous version is intact."))
        sys.exit(1)

def get_master_password(confirm: bool = False, label: str = "Master password") -> str:
    pwd = getpass.getpass(f"🔑  {label}: ")
    if not pwd:
        print(tr("❌  Master password nie może być pusty.", "❌  The master password cannot be empty."))
        sys.exit(1)
    if confirm:
        pwd2 = getpass.getpass(tr(f"🔑  Potwierdź {label.lower()}: ", f"🔑  Confirm {label.lower()}: "))
        if pwd != pwd2:
            print(tr("❌  Hasła nie pasują.", "❌  The passwords do not match."))
            sys.exit(1)
    return pwd

def vault_exists() -> bool:
    return VAULT_PATH.exists()

# ── Git sync ─────────────────────────────────────────────────────────────────
def git_push(label: str = "update") -> None:
    import subprocess
    repo = VAULT_PATH.parent
    if not (repo / ".git").exists():
        return  # repo nie skonfigurowane — cicho pomiń

    def run(*args):
        try:
            return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)
        except OSError as e:  # np. brak gita
            return subprocess.CompletedProcess("git", 127, stdout="", stderr=str(e))

    def failed(result, step: str) -> bool:
        if result.returncode == 0:
            return False
        # Nie przerywaj działania — vault już zapisany lokalnie
        reason = result.stderr.strip() or result.stdout.strip() or tr(f"kod {result.returncode}", f"code {result.returncode}")
        print(tr(f"  ⚠️   Git {step} nieudany: {reason}", f"  ⚠️   Git {step} failed: {reason}"))
        print(tr("       Vault jest zapisany na tym komputerze, ale nie na GitHubie.", "       The vault is saved on this computer, but not on GitHub."))
        return True

    # Sprawdź czy jest cokolwiek do commitowania (vault.enc.bak zostaje poza repozytorium)
    status = run("status", "--porcelain", "--", "vault.enc")
    if failed(status, "status") or not status.stdout.strip():
        return

    if (failed(run("add", "vault.enc"), "add")
            or failed(run("commit", "-m", f"vault: {label}"), "commit")
            or failed(run("push"), "push")):
        return
    print(tr("  ☁️   Zsynchronizowano z GitHub.", "  ☁️   Synced with GitHub."))

# ── Have I Been Pwned ────────────────────────────────────────────────────────
def leak_count(password: str) -> int:
    """Ile razy hasło wystąpiło w znanych wyciekach. OSError = nie udało się sprawdzić.

    Serwer dostaje tylko 5 pierwszych znaków skrótu SHA-1 i odsyła końcówki wszystkich
    skrótów, które tak się zaczynają. Właściwej końcówki szukamy już na tym komputerze."""
    import http.client
    import urllib.request

    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()  # SHA-1 narzuca API, nic nie chroni
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{digest[:5]}",
        headers={"Add-Padding": "true"},  # rozmiar dopełnionej odpowiedzi nie zdradza, o co pytamy
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8", "replace")
    except http.client.HTTPException as e:
        raise OSError(tr(f"urwana odpowiedź ({e})", f"the answer was cut off ({e})")) from e

    rows = [line.partition(":") for line in body.splitlines()]
    if not rows or not all(count.isdigit() for _, _, count in rows):
        raise OSError(tr("serwer nie odesłał listy skrótów", "the server did not send a list of hashes"))
    # licznik 0 to dopełnienie odpowiedzi, nie wyciek
    return sum(int(count) for suffix, _, count in rows if suffix == digest[5:])

# ── Generator haseł ──────────────────────────────────────────────────────────
def generate_password(length: int, use_upper: bool, use_digits: bool, use_special: bool) -> str:
    alphabet = string.ascii_lowercase
    required = []
    if use_upper:
        alphabet += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        alphabet += string.digits
        required.append(secrets.choice(string.digits))
    if use_special:
        special = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        alphabet += special
        required.append(secrets.choice(special))
    remaining = length - len(required)
    chars = required + [secrets.choice(alphabet) for _ in range(remaining)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

# ── Komendy ──────────────────────────────────────────────────────────────────
def cmd_generate(args) -> None:
    """Generuj hasło i zapisz do vault."""
    use_upper   = not args.no_upper
    use_digits  = not args.no_digits
    use_special = not args.no_special

    print(tr(f"\n🔐 Generator haseł  [{_kdf_info()}]", f"\n🔐 Password generator  [{_kdf_info()}]"))
    print(tr(f"   Długość: {args.length}  |  Liczba: {args.count}", f"   Length: {args.length}  |  Count: {args.count}"))
    print(tr("   Opcje: ", "   Options: ") + f"{'ABCD ' if use_upper else ''}{'0-9 ' if use_digits else ''}{'!@# ' if use_special else ''}")
    print("─" * 60)

    passwords = {}
    for i in range(args.count):
        password = generate_password(args.length, use_upper, use_digits, use_special)

        if args.label:
            label = args.label if args.count == 1 else f"{args.label}_{i+1}"
        else:
            prompt = tr(f"\n  🏷️  Etykieta dla hasła {i+1}/{args.count} (Enter = pomiń): ", f"\n  🏷️  Label for password {i+1}/{args.count} (Enter = skip): ")
            raw    = input(prompt).strip()
            label  = raw if raw else tr(f"haslo_{i+1}", f"password_{i+1}")

        print(f"  ✅ {label}: \033[1;32m{password}\033[0m")
        passwords[label] = password

    print("\n" + "─" * 60)

    master = get_master_password(confirm=not vault_exists())
    vault = load_vault(master)

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for label, password in passwords.items():
        if label in vault:
            # Zachowaj historię poprzednich wartości
            history = vault[label].get("history", [])
            history.append({"password": vault[label]["password"], "ts": vault[label]["ts"]})
            vault[label] = {"password": password, "ts": timestamp, "history": history}
        else:
            vault[label] = {"password": password, "ts": timestamp, "history": []}

    save_vault(vault, master)
    print(tr(f"  💾 Zapisano do vault: {VAULT_PATH}", f"  💾 Saved to the vault: {VAULT_PATH}"))
    git_push(f"add: {', '.join(passwords.keys())}")
    print(tr(
        f"✔  Gotowe! Wygenerowano {args.count} hasło/haseł.\n",
        f"✔  Done! {args.count} {'password' if args.count == 1 else 'passwords'} generated.\n",
    ))


def cmd_get(args) -> None:
    """Pobierz hasło z vault."""
    if not vault_exists():
        print(tr("❌  Vault nie istnieje. Wygeneruj najpierw jakieś hasło.", "❌  There is no vault. Generate a password first."))
        sys.exit(1)

    master = get_master_password()
    vault  = load_vault(master)

    label = args.label
    if label not in vault:
        # Fuzzy search
        matches = [k for k in vault if label.lower() in k.lower()]
        if not matches:
            print(tr(f"❌  Brak etykiety '{label}' w vault.", f"❌  No label '{label}' in the vault."))
            sys.exit(1)
        if len(matches) == 1:
            label = matches[0]
            print(tr(f"  ℹ️  Znaleziono: {label}", f"  ℹ️  Found: {label}"))
        else:
            print(tr(f"  Dopasowania dla '{label}':", f"  Matches for '{label}':"))
            for m in matches:
                print(f"    • {m}")
            sys.exit(0)

    entry = vault[label]
    password = entry["password"]
    ts = entry["ts"]

    print(f"\n  🏷️  {label}  [{ts}]")
    print(f"  🔑  \033[1;32m{password}\033[0m\n")

    if args.copy:
        if HAS_CLIPBOARD:
            pyperclip.copy(password)
            print(tr("  📋  Skopiowano do schowka.\n", "  📋  Copied to the clipboard.\n"))
        else:
            print(tr("  ⚠️   Zainstaluj pyperclip aby używać -c: pip install pyperclip\n", "  ⚠️   Install pyperclip to use -c: pip install pyperclip\n"))


def cmd_ls(args) -> None:
    """Wylistuj etykiety."""
    if not vault_exists():
        print(tr("Vault jest pusty.", "The vault is empty."))
        return

    master = get_master_password()
    vault  = load_vault(master)

    if not vault:
        print(tr("Vault jest pusty.", "The vault is empty."))
        return

    print(f"\n{tr('Etykieta', 'Label'):<30}  {tr('Data dodania', 'Added'):<20}  {tr('Wersji', 'Versions')}")
    print("─" * 60)
    for label, entry in sorted(vault.items()):
        versions = len(entry.get("history", [])) + 1
        print(f"  {label:<28}  {entry['ts']:<20}  {versions}")
    print(tr(f"\n  Łącznie: {len(vault)} wpisów  |  vault: {VAULT_PATH}\n", f"\n  Total: {entries_en(len(vault))}  |  vault: {VAULT_PATH}\n"))


def cmd_rm(args) -> None:
    """Usuń wpis z vault."""
    if not vault_exists():
        print(tr("❌  Vault nie istnieje.", "❌  There is no vault."))
        sys.exit(1)

    master = get_master_password()
    vault  = load_vault(master)

    if args.label not in vault:
        print(tr(f"❌  Brak etykiety '{args.label}'.", f"❌  No label '{args.label}'."))
        sys.exit(1)

    confirm = input(tr(f"  ⚠️  Usunąć '{args.label}'? [t/N]: ", f"  ⚠️  Delete '{args.label}'? [y/N]: ")).strip().lower()
    if confirm not in ("t", "y"):
        print(tr("  Anulowano.", "  Cancelled."))
        return

    del vault[args.label]
    save_vault(vault, master)
    git_push(f"rm: {args.label}")
    print(tr(f"  ✅ Usunięto '{args.label}'.", f"  ✅ Deleted '{args.label}'."))


def cmd_passwd(args) -> None:
    """Zmień master password — odszyfruj vault starym i zapisz ponownie nowym."""
    if not vault_exists():
        print(tr("❌  Vault nie istnieje.", "❌  There is no vault."))
        sys.exit(1)

    print(tr(f"\n🔑  Zmiana master password  [{_kdf_info()}]", f"\n🔑  Change of the master password  [{_kdf_info()}]"))
    old_master = get_master_password(label="Obecne master password")
    vault = load_vault(old_master)  # kończy z błędem, jeśli hasło złe

    new_master = get_master_password(confirm=True, label="Nowe master password")
    if new_master == old_master:
        print(tr("❌  Nowe master password musi się różnić od obecnego.", "❌  The new master password must differ from the current one."))
        sys.exit(1)

    save_vault(vault, new_master)
    try:  # kopia poprzedniej wersji też ma przestać działać ze starym hasłem
        _write_private(backup_path(), VAULT_PATH.read_bytes())
    except OSError as e:
        print(tr(f"  ⚠️  Stare hasło nadal otwiera kopię {backup_path()} (nie udało się jej podmienić: {e})", f"  ⚠️  The old password still opens the copy {backup_path()} (it could not be replaced: {e})"))
    git_push("change master password")
    print(tr("  ✅ Master password zmienione. Zapamiętaj je — stare przestaje działać.\n", "  ✅ Master password changed. Remember it: the old one no longer works.\n"))


def cmd_leaks(args) -> None:
    """Sprawdź w Have I Been Pwned, czy hasła z vault wyciekły."""
    if not vault_exists():
        print(tr("❌  Vault nie istnieje.", "❌  There is no vault."))
        sys.exit(1)

    master = get_master_password()
    vault  = load_vault(master)

    if args.label and args.label not in vault:
        print(tr(f"❌  Brak etykiety '{args.label}'.", f"❌  No entry with the label '{args.label}'."))
        sys.exit(1)
    labels = [args.label] if args.label else sorted(vault)
    if not labels:
        print(tr("Vault jest pusty.", "The vault is empty."))
        return

    print(tr("\n  Pytam api.pwnedpasswords.com. Wysyłam tylko 5 pierwszych znaków skrótu każdego hasła.\n",
             "\n  Asking api.pwnedpasswords.com. Only the first 5 characters of each password's hash are sent.\n"))
    leaked = 0
    for i, label in enumerate(labels):
        try:
            count = leak_count(vault[label]["password"])
        except OSError as e:
            print(tr(f"❌  Nie udało się sprawdzić '{label}': {e}", f"❌  Could not check '{label}': {e}"))
            print(tr(f"    Niesprawdzone hasła: {len(labels) - i} z {len(labels)}.", f"    Passwords not checked: {len(labels) - i} of {len(labels)}."))
            sys.exit(1)
        if count:
            leaked += 1
            print(tr(f"  ⚠️  {label}: w wyciekach {count} {'raz' if count == 1 else 'razy'}",
                     f"  ⚠️  {label}: found in leaks {count} {'time' if count == 1 else 'times'}"))
        else:
            print(f"  ✅ {label}")

    if leaked:
        print(tr(f"\n  Hasła z wycieków: {leaked} z {len(labels)}. Zmień je w serwisach.",
                 f"\n  Leaked passwords: {leaked} of {len(labels)}. Change them on the websites."))
        print(tr("  Nowe hasło pod tą samą etykietą: pg --label <etykieta>\n", "  New password under the same label: pg --label <label>\n"))
    else:
        print(tr(f"\n  Sprawdzone hasła: {len(labels)}. Żadnego nie ma w znanych wyciekach.\n",
                 f"\n  Passwords checked: {len(labels)}. None of them is in a known leak.\n"))


def cmd_import(args) -> None:
    """Importuj z plaintext passwords.txt (migracja)."""
    src = Path(args.file)
    if not src.exists():
        print(tr(f"❌  Plik '{src}' nie istnieje.", f"❌  File '{src}' does not exist."))
        sys.exit(1)

    entries = []
    with open(src, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # Format: [2026-05-29 14:04:47]  label:  password
            try:
                ts_part, rest = line.split("]", 1)
                ts = ts_part.lstrip("[")
                rest = rest.strip()
                label, password = rest.split(":", 1)
                entries.append({
                    "label":    label.strip(),
                    "password": password.strip(),
                    "ts":       ts,
                })
            except ValueError:
                print(tr(f"  ⚠️  Pominięto linię: {line}", f"  ⚠️  Line skipped: {line}"))

    print(tr(f"  ℹ️  Znaleziono {len(entries)} wpisów w {src}", f"  ℹ️  Found {entries_en(len(entries))} in {src}"))
    for e in entries:
        print(f"    • {e['label']:<25}  [{e['ts']}]")

    confirm = input(tr("\n  Importować do vault? [t/N]: ", "\n  Import into the vault? [y/N]: ")).strip().lower()
    if confirm not in ("t", "y"):
        print(tr("  Anulowano.", "  Cancelled."))
        return

    master = get_master_password(confirm=not vault_exists())
    vault  = load_vault(master)

    imported = 0
    for e in entries:
        label = e["label"]
        if label not in vault:
            vault[label] = {"password": e["password"], "ts": e["ts"], "history": []}
        else:
            # Dodaj do historii, nie nadpisuj
            history = vault[label].get("history", [])
            history.append({"password": e["password"], "ts": e["ts"]})
            vault[label]["history"] = history
        imported += 1

    save_vault(vault, master)
    git_push(tr(f"import: {imported} wpisów", f"import: {entries_en(imported)}"))
    print(tr(f"\n  ✅ Zaimportowano {imported} wpisów.", f"\n  ✅ Imported {entries_en(imported)}."))
    print(tr(f"  ⚠️  Usuń teraz {src}: rm {src}\n", f"  ⚠️  Now delete {src}: rm {src}\n"))


def cmd_export(args) -> None:
    """Eksportuj do plaintext (do git diff / backup)."""
    if not vault_exists():
        print(tr("❌  Vault nie istnieje.", "❌  There is no vault."))
        sys.exit(1)

    print(tr("  ⚠️  Export zapisze hasła w PLAINTEXT. Używaj ostrożnie.", "  ⚠️  The export writes the passwords in PLAIN TEXT. Be careful."))
    confirm = input(tr("  Kontynuować? [t/N]: ", "  Continue? [y/N]: ")).strip().lower()
    if confirm not in ("t", "y"):
        print(tr("  Anulowano.", "  Cancelled."))
        return

    master = get_master_password()
    vault  = load_vault(master)

    out = Path(args.output)
    with open(out, "w", encoding="utf-8") as f:
        for label, entry in sorted(vault.items()):
            f.write(f"[{entry['ts']}]  {label + ':':<30}  {entry['password']}\n")

    print(tr(f"  ✅ Wyeksportowano {len(vault)} wpisów do {out}", f"  ✅ Exported {entries_en(len(vault))} to {out}"))
    print(tr(f"  ⚠️  Pamiętaj: rm {out}  po użyciu.\n", f"  ⚠️  Remember: rm {out}  after use.\n"))


# ── Main ─────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(
        description=tr("passgen — zaszyfrowany menedżer haseł", "passgen: an encrypted password manager"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    # pg get <label>
    p_get = sub.add_parser("get", help=tr("Pobierz hasło", "Get a password"))
    p_get.add_argument("label")
    p_get.add_argument("-c", "--copy", action="store_true", help=tr("Kopiuj do schowka", "Copy to the clipboard"))

    # pg ls
    sub.add_parser("ls", help=tr("Lista etykiet", "List the labels"))

    # pg rm <label>
    p_rm = sub.add_parser("rm", help=tr("Usuń wpis", "Delete an entry"))
    p_rm.add_argument("label")

    # pg passwd
    sub.add_parser("passwd", help=tr("Zmień master password", "Change the master password"))

    # pg leaks [label]
    p_leaks = sub.add_parser("leaks", help=tr("Sprawdź w Have I Been Pwned, czy hasła wyciekły (internet)", "Check with Have I Been Pwned whether passwords leaked (internet)"))
    p_leaks.add_argument("label", nargs="?", help=tr("Tylko ta etykieta (domyślnie wszystkie)", "Only this label (all by default)"))

    # pg import <plik>
    p_import = sub.add_parser("import", help=tr("Importuj z plaintext passwords.txt", "Import from a plain text passwords.txt"))
    p_import.add_argument("file", nargs="?", default="passwords.txt")

    # pg export
    p_export = sub.add_parser("export", help=tr("Eksportuj do plaintext", "Export to plain text"))
    p_export.add_argument("-o", "--output", default="passwords_export.txt")

    # pg (generate) — domyślna komenda + flagi
    parser.add_argument("-l", "--length",     type=int, default=16)
    parser.add_argument("-n", "--count",      type=int, default=1)
    parser.add_argument("--label",            type=str, default="")
    parser.add_argument("--no-upper",         action="store_true")
    parser.add_argument("--no-digits",        action="store_true")
    parser.add_argument("--no-special",       action="store_true")

    args = parser.parse_args()

    if   args.command == "get":    cmd_get(args)
    elif args.command == "ls":     cmd_ls(args)
    elif args.command == "rm":     cmd_rm(args)
    elif args.command == "passwd": cmd_passwd(args)
    elif args.command == "leaks":  cmd_leaks(args)
    elif args.command == "import": cmd_import(args)
    elif args.command == "export": cmd_export(args)
    else:
        if args.length < 8:
            print(tr("⚠️  Minimalna długość to 8 znaków.", "⚠️  The minimum length is 8 characters."))
            return
        cmd_generate(args)


if __name__ == "__main__":
    main()
