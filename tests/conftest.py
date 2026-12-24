"""Testy sprawdzają polskie komunikaty, więc nie mogą zależeć od języka komputera. Angielski sprawdza test_language.py."""
import os

os.environ["PASSGEN_LANG"] = "pl"
