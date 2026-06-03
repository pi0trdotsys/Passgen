# passgen

Terminalowy generator i menedżer haseł z szyfrowaniem AES-256-GCM.

## Bezpieczeństwo

- Hasła przechowywane w zaszyfrowanym vault (`vault.enc`)
- AES-256-GCM + Argon2id (64 MB RAM, 3 iteracje)
- Master password nigdy nie trafia do historii terminala
- Vault można trzymać w prywatnym repo na GitHubie — bez master password jest bezużyteczny

## Instalacja

```bash
pip install cryptography argon2-cffi pyperclip

# Alias w ~/.zshrc
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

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

pg import passwords.txt   # migracja z plaintext
pg export                 # eksport do plaintext (ostrożnie)
```

## Vault w Git

Vault (`vault.enc`) jest automatycznie commitowany i pushowany po każdej zmianie.

```bash
# Setup na nowym urządzeniu
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

## Wymagania

- Python 3.8+
- `cryptography`
- `argon2-cffi` (opcjonalnie — fallback na PBKDF2)
- `pyperclip` (opcjonalnie — dla `-c`)
