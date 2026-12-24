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
import getpass
import tempfile
from datetime import datetime
from pathlib import Path

# ── Opcjonalne zależności ────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    print("Brak biblioteki 'cryptography'. Zainstaluj: pip install cryptography")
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
    return "Argon2id" if HAS_ARGON2 else "PBKDF2-SHA256 (zainstaluj argon2-cffi dla lepszego bezpieczeństwa)"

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
    print("❌  Błędne master password lub uszkodzony vault.")
    if not HAS_ARGON2:
        print("    Jeśli hasło jest dobre, vault mógł powstać z Argon2id: pip install argon2-cffi")
    if backup_path().exists():
        print(f"    Poprzednia wersja vaulta: {backup_path()}")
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
        print(f"❌  Nie zapisano vault: {e}")
        print("    Zmiany przepadły, poprzednia wersja jest nienaruszona.")
        sys.exit(1)

def get_master_password(confirm: bool = False, label: str = "Master password") -> str:
    pwd = getpass.getpass(f"🔑  {label}: ")
    if not pwd:
        print("❌  Master password nie może być pusty.")
        sys.exit(1)
    if confirm:
        pwd2 = getpass.getpass(f"🔑  Potwierdź {label.lower()}: ")
        if pwd != pwd2:
            print("❌  Hasła nie pasują.")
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
        reason = result.stderr.strip() or result.stdout.strip() or f"kod {result.returncode}"
        print(f"  ⚠️   Git {step} nieudany: {reason}")
        print("       Vault jest zapisany na tym komputerze, ale nie na GitHubie.")
        return True

    # Sprawdź czy jest cokolwiek do commitowania (vault.enc.bak zostaje poza repozytorium)
    status = run("status", "--porcelain", "--", "vault.enc")
    if failed(status, "status") or not status.stdout.strip():
        return

    if (failed(run("add", "vault.enc"), "add")
            or failed(run("commit", "-m", f"vault: {label}"), "commit")
            or failed(run("push"), "push")):
        return
    print("  ☁️   Zsynchronizowano z GitHub.")

# ── Have I Been Pwned ────────────────────────────────────────────────────────
def leak_count(password: str) -> int:
    """Ile razy hasło wystąpiło w znanych wyciekach. OSError = nie udało się sprawdzić.

    Serwer dostaje tylko 5 pierwszych znaków skrótu SHA-1 i odsyła końcówki wszystkich
    skrótów, które tak się zaczynają. Właściwej końcówki szukamy już na tym komputerze."""
    import http.client
    import urllib.request

    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # SHA-1 narzuca API
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{digest[:5]}",
        headers={"Add-Padding": "true"},  # rozmiar dopełnionej odpowiedzi nie zdradza, o co pytamy
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8", "replace")
    except http.client.HTTPException as e:
        raise OSError(f"urwana odpowiedź ({e})") from e

    rows = [line.partition(":") for line in body.splitlines()]
    if not rows or not all(count.isdigit() for _, _, count in rows):
        raise OSError("serwer nie odesłał listy skrótów")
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

    print(f"\n🔐 Generator haseł  [{_kdf_info()}]")
    print(f"   Długość: {args.length}  |  Liczba: {args.count}")
    print(f"   Opcje: {'ABCD ' if use_upper else ''}{'0-9 ' if use_digits else ''}{'!@# ' if use_special else ''}")
    print("─" * 60)

    passwords = {}
    for i in range(args.count):
        password = generate_password(args.length, use_upper, use_digits, use_special)

        if args.label:
            label = args.label if args.count == 1 else f"{args.label}_{i+1}"
        else:
            prompt = f"\n  🏷️  Etykieta dla hasła {i+1}/{args.count} (Enter = pomiń): "
            raw    = input(prompt).strip()
            label  = raw if raw else f"haslo_{i+1}"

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
    print(f"  💾 Zapisano do vault: {VAULT_PATH}")
    git_push(f"add: {', '.join(passwords.keys())}")
    print(f"✔  Gotowe! Wygenerowano {args.count} hasło/haseł.\n")


def cmd_get(args) -> None:
    """Pobierz hasło z vault."""
    if not vault_exists():
        print("❌  Vault nie istnieje. Wygeneruj najpierw jakieś hasło.")
        sys.exit(1)

    master = get_master_password()
    vault  = load_vault(master)

    label = args.label
    if label not in vault:
        # Fuzzy search
        matches = [k for k in vault if label.lower() in k.lower()]
        if not matches:
            print(f"❌  Brak etykiety '{label}' w vault.")
            sys.exit(1)
        if len(matches) == 1:
            label = matches[0]
            print(f"  ℹ️  Znaleziono: {label}")
        else:
            print(f"  Dopasowania dla '{label}':")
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
            print("  📋  Skopiowano do schowka.\n")
        else:
            print("  ⚠️   Zainstaluj pyperclip aby używać -c: pip install pyperclip\n")


def cmd_ls(args) -> None:
    """Wylistuj etykiety."""
    if not vault_exists():
        print("Vault jest pusty.")
        return

    master = get_master_password()
    vault  = load_vault(master)

    if not vault:
        print("Vault jest pusty.")
        return

    print(f"\n{'Etykieta':<30}  {'Data dodania':<20}  {'Wersji'}")
    print("─" * 60)
    for label, entry in sorted(vault.items()):
        versions = len(entry.get("history", [])) + 1
        print(f"  {label:<28}  {entry['ts']:<20}  {versions}")
    print(f"\n  Łącznie: {len(vault)} wpisów  |  vault: {VAULT_PATH}\n")


def cmd_rm(args) -> None:
    """Usuń wpis z vault."""
    if not vault_exists():
        print("❌  Vault nie istnieje.")
        sys.exit(1)

    master = get_master_password()
    vault  = load_vault(master)

    if args.label not in vault:
        print(f"❌  Brak etykiety '{args.label}'.")
        sys.exit(1)

    confirm = input(f"  ⚠️  Usunąć '{args.label}'? [t/N]: ").strip().lower()
    if confirm != "t":
        print("  Anulowano.")
        return

    del vault[args.label]
    save_vault(vault, master)
    git_push(f"rm: {args.label}")
    print(f"  ✅ Usunięto '{args.label}'.")


def cmd_passwd(args) -> None:
    """Zmień master password — odszyfruj vault starym i zapisz ponownie nowym."""
    if not vault_exists():
        print("❌  Vault nie istnieje.")
        sys.exit(1)

    print(f"\n🔑  Zmiana master password  [{_kdf_info()}]")
    old_master = get_master_password(label="Obecne master password")
    vault = load_vault(old_master)  # kończy z błędem, jeśli hasło złe

    new_master = get_master_password(confirm=True, label="Nowe master password")
    if new_master == old_master:
        print("❌  Nowe master password musi się różnić od obecnego.")
        sys.exit(1)

    save_vault(vault, new_master)
    try:  # kopia poprzedniej wersji też ma przestać działać ze starym hasłem
        _write_private(backup_path(), VAULT_PATH.read_bytes())
    except OSError as e:
        print(f"  ⚠️  Stare hasło nadal otwiera kopię {backup_path()} (nie udało się jej podmienić: {e})")
    git_push("change master password")
    print("  ✅ Master password zmienione. Zapamiętaj je — stare przestaje działać.\n")


def cmd_leaks(args) -> None:
    """Sprawdź w Have I Been Pwned, czy hasła z vault wyciekły."""
    if not vault_exists():
        print("❌  Vault nie istnieje.")
        sys.exit(1)

    master = get_master_password()
    vault  = load_vault(master)

    if args.label and args.label not in vault:
        print(f"❌  Brak etykiety '{args.label}'.")
        sys.exit(1)
    labels = [args.label] if args.label else sorted(vault)
    if not labels:
        print("Vault jest pusty.")
        return

    print("\n  Pytam api.pwnedpasswords.com. Wysyłam tylko 5 pierwszych znaków skrótu każdego hasła.\n")
    leaked = 0
    for i, label in enumerate(labels):
        try:
            count = leak_count(vault[label]["password"])
        except OSError as e:
            print(f"❌  Nie udało się sprawdzić '{label}': {e}")
            print(f"    Niesprawdzone hasła: {len(labels) - i} z {len(labels)}.")
            sys.exit(1)
        if count:
            leaked += 1
            print(f"  ⚠️  {label}: w wyciekach {count} {'raz' if count == 1 else 'razy'}")
        else:
            print(f"  ✅ {label}")

    if leaked:
        print(f"\n  Hasła z wycieków: {leaked} z {len(labels)}. Zmień je w serwisach.")
        print("  Nowe hasło pod tą samą etykietą: pg --label <etykieta>\n")
    else:
        print(f"\n  Sprawdzone hasła: {len(labels)}. Żadnego nie ma w znanych wyciekach.\n")


def cmd_import(args) -> None:
    """Importuj z plaintext passwords.txt (migracja)."""
    src = Path(args.file)
    if not src.exists():
        print(f"❌  Plik '{src}' nie istnieje.")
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
                print(f"  ⚠️  Pominięto linię: {line}")

    print(f"  ℹ️  Znaleziono {len(entries)} wpisów w {src}")
    for e in entries:
        print(f"    • {e['label']:<25}  [{e['ts']}]")

    confirm = input("\n  Importować do vault? [t/N]: ").strip().lower()
    if confirm != "t":
        print("  Anulowano.")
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
    git_push(f"import: {imported} wpisów")
    print(f"\n  ✅ Zaimportowano {imported} wpisów.")
    print(f"  ⚠️  Usuń teraz {src}: rm {src}\n")


def cmd_export(args) -> None:
    """Eksportuj do plaintext (do git diff / backup)."""
    if not vault_exists():
        print("❌  Vault nie istnieje.")
        sys.exit(1)

    print("  ⚠️  Export zapisze hasła w PLAINTEXT. Używaj ostrożnie.")
    confirm = input("  Kontynuować? [t/N]: ").strip().lower()
    if confirm != "t":
        print("  Anulowano.")
        return

    master = get_master_password()
    vault  = load_vault(master)

    out = Path(args.output)
    with open(out, "w", encoding="utf-8") as f:
        for label, entry in sorted(vault.items()):
            f.write(f"[{entry['ts']}]  {label + ':':<30}  {entry['password']}\n")

    print(f"  ✅ Wyeksportowano {len(vault)} wpisów do {out}")
    print(f"  ⚠️  Pamiętaj: rm {out}  po użyciu.\n")


# ── Main ─────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(
        description="passgen — zaszyfrowany menedżer haseł",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    # pg get <label>
    p_get = sub.add_parser("get", help="Pobierz hasło")
    p_get.add_argument("label")
    p_get.add_argument("-c", "--copy", action="store_true", help="Kopiuj do schowka")

    # pg ls
    sub.add_parser("ls", help="Lista etykiet")

    # pg rm <label>
    p_rm = sub.add_parser("rm", help="Usuń wpis")
    p_rm.add_argument("label")

    # pg passwd
    sub.add_parser("passwd", help="Zmień master password")

    # pg leaks [label]
    p_leaks = sub.add_parser("leaks", help="Sprawdź w Have I Been Pwned, czy hasła wyciekły (internet)")
    p_leaks.add_argument("label", nargs="?", help="Tylko ta etykieta (domyślnie wszystkie)")

    # pg import <plik>
    p_import = sub.add_parser("import", help="Importuj z plaintext passwords.txt")
    p_import.add_argument("file", nargs="?", default="passwords.txt")

    # pg export
    p_export = sub.add_parser("export", help="Eksportuj do plaintext")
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
            print("⚠️  Minimalna długość to 8 znaków.")
            return
        cmd_generate(args)


if __name__ == "__main__":
    main()
