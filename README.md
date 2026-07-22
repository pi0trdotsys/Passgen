# passgen

Terminal password manager with AES-256-GCM encryption and Argon2id key derivation.

> 🇵🇱 [Polska wersja poniżej](#polska-wersja)

---

## Security

- Passwords stored in an encrypted vault (`vault.enc`)
- AES-256-GCM + Argon2id (64 MB RAM, 3 iterations)
- Master password never enters terminal history
- Vault can be kept in a private GitHub repo — without the master password it's useless

---

## Installation

```bash
pip install cryptography argon2-cffi pyperclip
```

Add alias to `~/.zshrc`:

```bash
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

---

## Usage

```bash
pg                        # generate password (interactive)
pg --label github         # generate with label
pg -l 32 -n 3             # 3 passwords, 32 characters each
pg --no-special           # no special characters
pg get github             # retrieve password
pg get github -c          # copy to clipboard
pg ls                     # list labels
pg rm github              # delete entry
pg passwd                 # change master password
pg import passwords.txt   # migrate from plaintext
pg export                 # export to plaintext (careful)
```

---

## Vault in Git

The vault (`vault.enc`) is automatically committed and pushed after every change.

```bash
# Setup on a new device
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

---

## Requirements

- Python 3.8+
- `cryptography`
- `argon2-cffi` (optional — fallback to PBKDF2)
- `pyperclip` (optional — for `-c`)

---

---

# Polska wersja

Terminalowy generator i menedżer haseł z szyfrowaniem AES-256-GCM.

---

## Bezpieczeństwo

- Hasła przechowywane w zaszyfrowanym vault (`vault.enc`)
- AES-256-GCM + Argon2id (64 MB RAM, 3 iteracje)
- Master password nigdy nie trafia do historii terminala
- Vault można trzymać w prywatnym repo na GitHubie — bez master password jest bezużyteczny

---

## Instalacja

```bash
pip install cryptography argon2-cffi pyperclip
```

Alias w `~/.zshrc`:

```bash
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

---

## Użycie

```bash
pg                        # generuj hasło (interaktywnie)
pg --label github         # generuj z etykietą
pg -l 32 -n 3             # 3 hasła po 32 znaki
pg --no-special           # bez znaków specjalnych
pg get github             # pobierz hasło
pg get github -c          # skopiuj do schowka
pg ls                     # lista etykiet
pg rm github              # usuń wpis
pg passwd                 # zmień master password
pg import passwords.txt   # migracja z plaintext
pg export                 # eksport do plaintext (ostrożnie)
```

---

## Vault w Git

Vault (`vault.enc`) jest automatycznie commitowany i pushowany po każdej zmianie.

```bash
# Setup na nowym urządzeniu
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

---

## Wymagania

- Python 3.8+
- `cryptography`
- `argon2-cffi` (opcjonalnie — fallback na PBKDF2)
- `pyperclip` (opcjonalnie — dla `-c`)
