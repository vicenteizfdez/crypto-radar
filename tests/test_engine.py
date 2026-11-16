"""Motor de reglas, intérpretes y redacción de fragmentos."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from crypto_radar.engine import Rule, load_rules, safe_snippet
from crypto_radar.kb import load_kb
from crypto_radar.parsers import ec_curve, jwt_alg, openssl_cipher, tls_version
from crypto_radar.values import Name
from tests.conftest import ScanSource


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (
            'jwt.encode(p, "mi-secreto-real", algorithm="HS256")',
            'jwt.encode(p, "…", algorithm="HS256")',
        ),
        ("hashlib.new('md5', b'datos privados')", "hashlib.new('md5', b'…')"),
        (
            "crypto.createCipheriv('aes-128-ecb', `clave ${x}`, iv)",
            "crypto.createCipheriv('aes-128-ecb', `…`, iv)",
        ),
        ("x = ''", "x = ''"),
        ("k = 'con \\' escape y secreto'", "k = '…'"),
    ],
)
def test_safe_snippet_oculta_literales(line: str, expected: str) -> None:
    assert safe_snippet(line) == expected


def test_los_secretos_no_llegan_a_las_salidas(scan_source: ScanSource) -> None:
    result = scan_source("import jwt\njwt.encode(p, 'hunter2-secreto', algorithm='HS256')\n")
    assert result.assets
    assert "hunter2" not in result.model_dump_json()


def test_safe_snippet_limita_longitud() -> None:
    assert len(safe_snippet("x = 1  # " + "a" * 500)) == 160


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("aes-128-ecb", [("aes", {"key_bits": 128, "mode": "ecb"}), ("ecb", {})]),
        ("aes-256-gcm", [("aes", {"key_bits": 256, "mode": "gcm"}), ("gcm", {})]),
        ("AES-256-CTR", [("aes", {"key_bits": 256, "mode": "ctr"})]),
        ("des-ede3-cbc", [("3des", {"mode": "cbc"})]),
        ("des-cbc", [("des", {"mode": "cbc"})]),
        ("rc4", [("rc4", {})]),
        ("bf-cbc", [("blowfish", {"mode": "cbc"})]),
        ("chacha20-poly1305", [("chacha20-poly1305", {})]),
        ("aes-mi-clave-secreta", []),
        ("descripcion", []),
        ("", []),
    ],
)
def test_openssl_cipher(name: str, expected: list[object]) -> None:
    assert openssl_cipher(name) == expected


def test_jwt_alg_es_estricto() -> None:
    assert [f for f, _ in jwt_alg(("none", "HS256", "RS512", "PS256", "ES256K", "EdDSA"))] == [
        "jwt-none",
        "hmac-sha2",
        "rsa",
        "rsa",
        "ecdsa",
        "eddsa",
    ]
    assert jwt_alg("hsecreto") == [] and jwt_alg("estado") == [] and jwt_alg(3) == []


def test_ec_curve_y_tls_version() -> None:
    assert ec_curve("secp192r1")[0][0] == "ec-weak-curve"
    assert ec_curve(Name("ec.SECP384R1"))[0][0] == "ecdh"
    assert ec_curve("prime256v1")[0][0] == "ecdh"
    assert ec_curve("p256-pero-esto-es-otra-cosa") == []
    assert tls_version("TLSv1.1") == [("tls1.1", {})]
    assert tls_version("TLSv1_method") == [("tls1.0", {})]
    assert tls_version("SSLv23") == []


@pytest.mark.parametrize("language", ["python"])
def test_las_reglas_apuntan_a_la_kb(language: str) -> None:
    kb = load_kb()
    for rule in load_rules(language):
        if rule.algorithm is not None:
            assert kb.resolve(rule.algorithm, {}) is not None, rule.id


def test_regla_exige_algorithm_o_select() -> None:
    base = {"id": "X", "title": "t", "usage": "hash", "kind": "call", "names": ["a.b"]}
    with pytest.raises(ValidationError):
        Rule.model_validate(base)
    with pytest.raises(ValidationError):
        Rule.model_validate({**base, "select": {"arg": {"pos": 0}, "parser": "no_existe"}})
