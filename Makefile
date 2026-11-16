# El entorno virtual vive en el disco de WSL (mucho más rápido que /mnt/c).
VENV ?= $(HOME)/.venvs/crypto-radar
BIN  := $(VENV)/bin

.PHONY: setup test lint types check kb-check

setup:
	python3 -m venv $(VENV)
	$(BIN)/pip install -q -U pip
	$(BIN)/pip install -q -e ".[dev]"

test:
	$(BIN)/pytest

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

types:
	$(BIN)/mypy

# Puerta de calidad: los tres en verde.
check: lint types test

kb-check:
	$(BIN)/crypto-radar kb check
