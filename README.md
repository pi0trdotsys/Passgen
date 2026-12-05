# Passgen

**Terminal password manager with AES-256-GCM and Argon2id · Terminalowy menedżer haseł z AES-256-GCM i Argon2id**

🇬🇧 English · [🇵🇱 Polski](README.pl.md)

[![License](https://img.shields.io/github/license/pi0trdotsys/Passgen)](LICENSE)
![Python](https://img.shields.io/badge/language-Python-3776AB)

Terminal password manager with AES-256-GCM encryption and Argon2id key derivation.

## Features

- Generates passwords (length, count, label, optional no special characters).
- Stores passwords in an encrypted vault (`vault.enc`).
- Retrieves entries (`pg get`), optionally copying to the clipboard (`-c`).
- Lists labels, deletes entries, changes the master password.
- Imports from a plaintext file and exports to plaintext (the README warns: careful).
- The vault (`vault.enc`) is automatically committed and pushed after every change when it lives in a git repository.

## Security

These points are as stated by the project:

- Passwords stored in an encrypted vault (`vault.enc`)
- AES-256-GCM + Argon2id (64 MB RAM, 3 iterations)
- Master password never enters terminal history
- Vault can be kept in a private GitHub repo — without the master password it's useless

## Tech stack

- Python 3.8+ (single file: `passgen.py`)
- `cryptography`
- `argon2-cffi` (optional — fallback to PBKDF2)
- `pyperclip` (optional — for `-c`)

## Getting started

```bash
pip install cryptography argon2-cffi pyperclip
```

Add alias to `~/.zshrc`:

```bash
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

### Usage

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

### Vault in Git

The vault (`vault.enc`) is automatically committed and pushed after every change.

```bash
# Setup on a new device
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

## Project status

Active

## License

MIT — see [LICENSE](LICENSE).
