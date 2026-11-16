"""Aceptación: colector Python + reglas + CBOM 1.6 válido sobre el proyecto de ejemplo."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from crypto_radar.cli import app
from crypto_radar.outputs import cbom
from crypto_radar.scan import scan_path
from tests.conftest import EXAMPLES, found

PROJECT = EXAMPLES / "proyecto_python"

# (fichero, línea, id de la KB): etiquetado a mano leyendo el código del ejemplo.
EXPECTED = {
    ("app/auth.py", 15, "md5"),
    ("app/auth.py", 23, "pbkdf2-low-iter"),
    ("app/auth.py", 27, "pbkdf2"),
    ("app/auth.py", 31, "insecure-prng-python"),
    ("app/auth.py", 39, "csprng"),
    ("app/auth.py", 43, "hmac-sha1"),
    ("app/auth.py", 47, "hmac-sha2"),
    ("app/auth.py", 47, "hmac-short-key"),
    ("app/auth.py", 51, "eddsa"),
    ("app/auth.py", 55, "jwt-none"),
    ("app/auth.py", 55, "hmac-sha2"),
    ("app/auth.py", 59, "jwt-verify-disabled"),
    ("app/crypto_utils.py", 10, "3des"),
    ("app/crypto_utils.py", 14, "aes"),
    ("app/crypto_utils.py", 14, "ecb"),
    ("app/crypto_utils.py", 18, "aes"),
    ("app/crypto_utils.py", 18, "gcm"),
    ("app/crypto_utils.py", 22, "rsa-lt-2048"),
    ("app/crypto_utils.py", 26, "rsa-2048"),
    ("app/crypto_utils.py", 30, "ecdh"),
    ("app/crypto_utils.py", 34, "ecdsa"),
    ("app/crypto_utils.py", 34, "sha256"),
    ("app/crypto_utils.py", 38, "rsa-pkcs1v15-enc"),
    ("app/client.py", 10, "tls-verify-disabled"),
    ("app/client.py", 14, "tls1.0"),
    ("app/client.py", 15, "tls-verify-disabled"),
    ("app/client.py", 25, "md5"),
}


def test_hallazgos_exactos_sobre_el_ejemplo() -> None:
    result = scan_path(PROJECT)
    assert found(result) == EXPECTED
    # Negativos deliberados del ejemplo: no deben aparecer.
    lines = {(p, line) for p, line, _ in found(result)}
    assert ("app/auth.py", 19) not in lines  # md5 con usedforsecurity=False
    assert ("app/auth.py", 35) not in lines  # random para barajar cartas
    assert [s.location.line for s in result.suppressions] == [21]  # sha1 silenciado con motivo
    assert [loc.line for loc in result.invalid_suppressions] == [25]  # supresión sin motivo
    assert len(result.errors) == 1 and "broken.py" in result.errors[0]


def test_cli_genera_cbom_valido(tmp_path: Path) -> None:
    out = tmp_path / "ejemplo.cbom.json"
    run = CliRunner().invoke(app, ["scan", str(PROJECT), "--cbom", str(out)])
    assert run.exit_code == 0, run.output
    doc = json.loads(out.read_text("utf-8"))
    assert cbom.validation_errors(doc) == []
    assert doc["specVersion"] == "1.6"
    names = {c["name"] for c in doc["components"]}
    assert {"MD5", "Triple DES (TDEA)", "Modo ECB", "TLS 1.0"} <= names
    total = sum(len(c["evidence"]["occurrences"]) for c in doc["components"])
    assert total == len(EXPECTED)


def test_umbral_ci(tmp_path: Path) -> None:
    runner = CliRunner()
    assert runner.invoke(app, ["scan", str(PROJECT), "--fail-on", "obsolete"]).exit_code == 1
    assert runner.invoke(app, ["scan", str(PROJECT), "--fail-on", "obsolete=99"]).exit_code == 0
    base = tmp_path / "base.json"
    assert runner.invoke(app, ["scan", str(PROJECT), "--json", str(base)]).exit_code == 0
    args = ["scan", str(PROJECT), "--baseline", str(base), "--fail-on", "obsolete,weak_today"]
    assert runner.invoke(app, args).exit_code == 0
    assert runner.invoke(app, ["scan", str(PROJECT), "--fail-on", "inventada"]).exit_code == 2
