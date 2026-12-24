# Passgen

**Terminal password manager with AES-256-GCM and Argon2id · Terminalowy menedżer haseł z AES-256-GCM i Argon2id**

[🇬🇧 English](README.md) · 🇵🇱 Polski

[![License](https://img.shields.io/github/license/pi0trdotsys/Passgen)](LICENSE)
![Python](https://img.shields.io/badge/language-Python-3776AB)

Terminalowy generator i menedżer haseł z szyfrowaniem AES-256-GCM.

## Funkcje

- Generuje hasła (długość, liczba, etykieta, opcjonalnie bez znaków specjalnych).
- Przechowuje hasła w zaszyfrowanym vault (`vault.enc`).
- Pobiera wpisy (`pg get`), opcjonalnie kopiując do schowka (`-c`).
- Wyświetla etykiety, usuwa wpisy, zmienia master password.
- Import z pliku plaintext i eksport do plaintext (README ostrzega: ostrożnie).
- Vault (`vault.enc`) jest automatycznie commitowany i pushowany po każdej zmianie, gdy leży w repozytorium git.
- Przerwany zapis nie uszkodzi vaulta, a poprzednia wersja zostaje obok jako `vault.enc.bak`.

## Bezpieczeństwo

Punkty poniżej pochodzą z opisu projektu:

- Hasła przechowywane w zaszyfrowanym vault (`vault.enc`)
- AES-256-GCM + Argon2id (64 MB RAM, 3 iteracje)
- Master password nigdy nie trafia do historii terminala
- Vault można trzymać w prywatnym repo na GitHubie - bez master password jest bezużyteczny

## Technologie

- Python 3.8+ (jeden plik: `passgen.py`)
- `cryptography`
- `argon2-cffi` (opcjonalnie - fallback na PBKDF2; taki vault otworzy się też po doinstalowaniu, a następny zapis przejdzie na Argon2id)
- `pyperclip` (opcjonalnie - dla `-c`)

## Szybki start

```bash
pip install cryptography argon2-cffi pyperclip
```

Alias w `~/.zshrc`:

```bash
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

### Użycie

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

### Vault w Git

Vault (`vault.enc`) jest automatycznie commitowany i pushowany po każdej zmianie.
Gdy któryś krok gita się nie uda, `pg` napisze który i dlaczego; zmiana i tak jest zapisana na komputerze.

```bash
# Setup na nowym urządzeniu
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

### Przywracanie poprzedniej wersji

Każdy zapis zostawia poprzedni vault w `vault.enc.bak` (tylko dla Ciebie, nie trafia do gita):

```bash
cp ~/.config/passgen/vault.enc.bak ~/.config/passgen/vault.enc
```

Po `pg passwd` kopia otwiera się tylko nowym master password.

## Status projektu

Aktywny (Active)

## Licencja

MIT - zobacz [LICENSE](LICENSE).
