<div align="center">

# Passgen

**A password generator and manager for the terminal: one encrypted file, one master password, no account.**

🇬🇧 English · [🇵🇱 Polski](README.pl.md)

[![CI](https://github.com/pi0trdotsys/Passgen/actions/workflows/ci.yml/badge.svg)](https://github.com/pi0trdotsys/Passgen/actions/workflows/ci.yml)
![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
[![License](https://img.shields.io/github/license/pi0trdotsys/Passgen)](LICENSE)

[Report a problem](https://github.com/pi0trdotsys/Passgen/issues)

</div>

Passgen makes strong passwords and keeps them in an encrypted vault on your computer. You type `pg`, give the password a name, and later get it back with `pg get`. If you want the same passwords on several computers, the vault can live in your own private Git repository. The whole program is one Python file, so it is easy to read before you trust it.

## Screenshots

| New password, then reading it back | List of entries (sample data) |
|:---:|:---:|
| <img src="docs/screenshots/en/generate.png" width="420" alt="Terminal: the command pg --label github -l 24 creates a 24-character password and saves it in the vault, then pg get github shows it again"> | <img src="docs/screenshots/en/list.png" width="420" alt="Terminal: pg ls shows a table with the name, date and number of versions of seven sample entries"> |

## Features

- **Strong passwords:** 16 characters by default. You choose the length, how many to make, and whether to leave out capital letters, digits or special characters.
- **Encrypted vault:** all passwords are in one file, `vault.enc`, which opens only with your master password.
- **Quick access:** `pg get github` shows a password and `-c` also copies it to the clipboard. Part of the name is enough.
- **Old passwords stay:** when you generate a new password under the same name, the previous one is kept in the vault.
- **Sync through Git:** if the vault is in a Git repository, every change is committed and pushed automatically.
- **Safe saving:** an interrupted save cannot damage the vault, and the previous version stays next to it as `vault.enc.bak`.
- **Import and export:** you can move your passwords from a text file and back. Be careful: the exported file is not encrypted.

## Getting started

### Install

You need Python 3.8 or newer.

```bash
git clone https://github.com/pi0trdotsys/Passgen.git
cd Passgen
pip install cryptography argon2-cffi pyperclip
mkdir -p ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

Add the short command `pg` (this example is for zsh; for bash use `~/.bashrc`):

```bash
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

Then type `pg`. The first time, you choose your master password. Remember it well: without it the vault cannot be opened.

### Update

In the folder with the downloaded repository:

```bash
git pull
cp passgen.py ~/.config/passgen/passgen.py
```

## Usage

```bash
pg                        # generate a password and ask for its name
pg --label github         # generate a password named github
pg -l 32 -n 3             # 3 passwords, 32 characters each
pg --no-special           # no special characters (also: --no-upper, --no-digits)
pg get github             # show a password
pg get github -c          # show it and copy it to the clipboard
pg ls                     # list the names
pg rm github              # delete an entry
pg passwd                 # change the master password
pg leaks                  # check with Have I Been Pwned whether passwords leaked (internet)
pg import passwords.txt   # add passwords from a text file
pg export                 # save everything to an unencrypted text file (careful)
```

The file for `pg import` has one password per line, in the same format that `pg export` writes:

```
[2026-05-29 14:04:47]  github:  password
```

If a name is already in the vault, its password stays and the imported one goes to the history of that entry. Delete both text files when you no longer need them.

### Vault in Git

If `~/.config/passgen` is a Git repository, Passgen commits and pushes `vault.enc` after every change. If a Git step fails, `pg` says which one and why, and the change is still saved on your computer. To use the same vault on a new computer:

```bash
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

### Restoring the previous version

Every save keeps the previous vault in `vault.enc.bak`. Only you can read this file and it is not added to Git.

```bash
cp ~/.config/passgen/vault.enc.bak ~/.config/passgen/vault.enc
```

After `pg passwd` the backup opens only with the new master password.

## Security

- The vault is encrypted with AES-256-GCM. The key comes from your master password through Argon2id (64 MB of memory, 3 iterations).
- Without `argon2-cffi` Passgen uses the weaker PBKDF2. Such a vault still opens after you install the library, and the next save switches it to Argon2id.
- You type the master password at a hidden prompt, so it never gets into the terminal history.
- You can keep the vault in a private GitHub repository: without the master password it is useless. Older versions in the Git history still open with the master password they were saved with, also after `pg passwd`.
- These points describe how the code works. They are not the result of an outside audit.

## Privacy

Passgen has no account, server or statistics. It uses the network only for `git push` to your own repository, if you set one up.

## Tech stack

- Python 3.8+, one file: `passgen.py`
- `cryptography` (encryption)
- `argon2-cffi` (optional, the stronger way to make the key)
- `pyperclip` (optional, for copying with `-c`)

## Development

```bash
pip install cryptography argon2-cffi pytest
pytest -q
```

The tests cover the commands, encryption, interrupted saves and missing optional libraries. GitHub Actions runs them on every pull request.

## Project status

Active. Known limitations:

- The messages are in Polish on a Polish system and in English on any other. `PASSGEN_LANG=pl` or `PASSGEN_LANG=en` overrides it.
- A new password is shown on the screen in plain text.
- There is no command that shows older passwords of an entry; `pg ls` shows only how many there are.

## License

MIT, see [LICENSE](LICENSE).
