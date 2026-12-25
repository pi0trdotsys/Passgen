<div align="center">

# Passgen

**Generator i menedżer haseł do terminala: jeden zaszyfrowany plik, jedno hasło główne, bez konta.**

[🇬🇧 English](README.md) · 🇵🇱 Polski

[![CI](https://github.com/pi0trdotsys/Passgen/actions/workflows/ci.yml/badge.svg)](https://github.com/pi0trdotsys/Passgen/actions/workflows/ci.yml)
![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
[![License](https://img.shields.io/github/license/pi0trdotsys/Passgen)](LICENSE)

[Zgłoś problem](https://github.com/pi0trdotsys/Passgen/issues)

</div>

Passgen tworzy silne hasła i trzyma je w zaszyfrowanym sejfie (vault) na Twoim komputerze. Wpisujesz `pg`, nadajesz hasłu nazwę, a później odczytujesz je przez `pg get`. Jeśli chcesz mieć te same hasła na kilku komputerach, sejf może leżeć w Twoim prywatnym repozytorium Git. Cały program to jeden plik w Pythonie, więc łatwo go przeczytać, zanim mu zaufasz.

## Zrzuty ekranu

| Nowe hasło i jego odczytanie | Lista wpisów (dane przykładowe) |
|:---:|:---:|
| <img src="docs/screenshots/generate.png" width="420" alt="Terminal: polecenie pg --label github -l 24 tworzy hasło z 24 znaków i zapisuje je w sejfie, a pg get github pokazuje je ponownie"> | <img src="docs/screenshots/list.png" width="420" alt="Terminal: pg ls pokazuje tabelę z nazwą, datą i liczbą wersji siedmiu przykładowych wpisów"> |

## Funkcje

- **Silne hasła:** domyślnie 16 znaków. Wybierasz długość, liczbę haseł oraz to, czy pominąć wielkie litery, cyfry lub znaki specjalne.
- **Zaszyfrowany sejf:** wszystkie hasła są w jednym pliku, `vault.enc`, który otwiera tylko Twoje hasło główne (master password).
- **Szybki dostęp:** `pg get github` pokazuje hasło, a `-c` dodatkowo kopiuje je do schowka. Wystarczy część nazwy.
- **Stare hasła zostają:** gdy wygenerujesz nowe hasło pod tą samą nazwą, poprzednie zostaje w sejfie.
- **Synchronizacja przez Git:** jeśli sejf jest w repozytorium Git, każda zmiana jest automatycznie commitowana i wypychana.
- **Bezpieczny zapis:** przerwany zapis nie uszkodzi sejfu, a poprzednia wersja zostaje obok jako `vault.enc.bak`.
- **Import i eksport:** hasła możesz przenieść z pliku tekstowego i z powrotem. Uważaj: wyeksportowany plik nie jest zaszyfrowany.

## Jak zacząć

### Instalacja

Potrzebujesz Pythona 3.8 lub nowszego.

```bash
git clone https://github.com/pi0trdotsys/Passgen.git
cd Passgen
pip install cryptography argon2-cffi pyperclip
mkdir -p ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

Dodaj krótkie polecenie `pg` (przykład dla zsh; w bashu użyj `~/.bashrc`):

```bash
echo 'alias pg="python3 ~/.config/passgen/passgen.py"' >> ~/.zshrc
source ~/.zshrc
```

Potem wpisz `pg`. Za pierwszym razem ustalasz hasło główne. Dobrze je zapamiętaj: bez niego sejfu nie da się otworzyć.

### Aktualizacja

W folderze z pobranym repozytorium:

```bash
git pull
cp passgen.py ~/.config/passgen/passgen.py
```

## Obsługa

```bash
pg                        # generuj hasło i zapytaj o nazwę
pg --label github         # generuj hasło o nazwie github
pg -l 32 -n 3             # 3 hasła po 32 znaki
pg --no-special           # bez znaków specjalnych (także: --no-upper, --no-digits)
pg get github             # pokaż hasło
pg get github -c          # pokaż je i skopiuj do schowka
pg ls                     # lista nazw
pg rm github              # usuń wpis
pg passwd                 # zmień hasło główne
pg leaks                  # sprawdź w Have I Been Pwned, czy hasła wyciekły (internet)
pg import passwords.txt   # dodaj hasła z pliku tekstowego
pg export                 # zapisz wszystko do niezaszyfrowanego pliku (ostrożnie)
```

Plik dla `pg import` ma jedno hasło w wierszu, w tym samym formacie, w którym zapisuje je `pg export`:

```
[2026-05-29 14:04:47]  github:  haslo
```

Jeśli nazwa jest już w sejfie, jej hasło zostaje, a importowane trafia do historii tego wpisu. Usuń oba pliki tekstowe, gdy przestaną być potrzebne.

### Sejf w Gicie

Jeśli `~/.config/passgen` jest repozytorium Git, Passgen commituje i wypycha `vault.enc` po każdej zmianie. Gdy któryś krok Gita się nie uda, `pg` napisze który i dlaczego, a zmiana i tak jest zapisana na komputerze. Żeby użyć tego samego sejfu na nowym komputerze:

```bash
git clone git@github.com:USER/passgen-vault.git ~/.config/passgen
cp passgen.py ~/.config/passgen/passgen.py
```

### Przywracanie poprzedniej wersji

Każdy zapis zostawia poprzedni sejf w `vault.enc.bak`. Ten plik możesz czytać tylko Ty i nie trafia on do Gita.

```bash
cp ~/.config/passgen/vault.enc.bak ~/.config/passgen/vault.enc
```

Po `pg passwd` kopia otwiera się tylko nowym hasłem głównym.

## Bezpieczeństwo

- Sejf jest zaszyfrowany algorytmem AES-256-GCM. Klucz powstaje z hasła głównego przez Argon2id (64 MB pamięci, 3 iteracje).
- Bez `argon2-cffi` Passgen używa słabszego PBKDF2. Taki sejf otworzy się też po doinstalowaniu biblioteki, a następny zapis przejdzie na Argon2id.
- Hasło główne wpisujesz w ukrytym polu, więc nigdy nie trafia do historii terminala.
- Sejf możesz trzymać w prywatnym repozytorium na GitHubie: bez hasła głównego jest bezużyteczny. Starsze wersje w historii Gita nadal otwiera hasło główne, z którym je zapisano, także po `pg passwd`.
- Te punkty opisują działanie kodu. Nie są wynikiem zewnętrznego audytu.

## Prywatność

Passgen nie ma konta, serwera ani statystyk. Z sieci korzysta tylko przy `git push` do Twojego repozytorium, jeśli je ustawisz.

## Technologie

- Python 3.8+, jeden plik: `passgen.py`
- `cryptography` (szyfrowanie)
- `argon2-cffi` (opcjonalnie, mocniejszy sposób tworzenia klucza)
- `pyperclip` (opcjonalnie, do kopiowania przez `-c`)

## Dla deweloperów

```bash
pip install cryptography argon2-cffi pytest
pytest -q
```

Testy obejmują polecenia, szyfrowanie, przerwany zapis i brak opcjonalnych bibliotek. GitHub Actions uruchamia je w każdym pull requeście.

## Status projektu

Aktywny. Znane ograniczenia:

- Komunikaty są po polsku w polskim systemie, a w każdym innym po angielsku. Język wymusisz przez `PASSGEN_LANG=pl` albo `PASSGEN_LANG=en`.
- Nowe hasło jest pokazywane na ekranie otwartym tekstem.
- Nie ma polecenia, które pokazuje starsze hasła wpisu; `pg ls` podaje tylko, ile ich jest.

## Licencja

MIT, zobacz [LICENSE](LICENSE).
