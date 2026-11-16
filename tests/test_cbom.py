from __future__ import annotations

import datetime as dt
import json

from crypto_radar.kb import load_kb
from crypto_radar.outputs import cbom
from tests.conftest import ScanSource

CODE = """import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
import ssl
a = hashlib.md5(b'x')
b = hashlib.md5(b'y')
k = rsa.generate_private_key(65537, 2048)
c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
"""


def test_documento_valido_y_agrupado(scan_source: ScanSource) -> None:
    doc = cbom.build(scan_source(CODE), load_kb())
    assert cbom.validation_errors(doc) == []
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    by_name = {c["name"]: c for c in doc["components"]}
    md5 = by_name["MD5"]
    assert md5["type"] == "cryptographic-asset"
    assert md5["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"
    assert [o["line"] for o in md5["evidence"]["occurrences"]] == [4, 5]
    rsa = by_name["RSA de 2048 a 3071 bits"]["cryptoProperties"]["algorithmProperties"]
    assert rsa["parameterSetIdentifier"] == "2048"
    assert rsa["classicalSecurityLevel"] == 112 and rsa["nistQuantumSecurityLevel"] == 0
    tls = by_name["TLS 1.0"]["cryptoProperties"]
    assert tls == {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}}
    props = {p["name"]: p["value"] for p in md5["properties"]}
    assert props["crypto-radar:classification"] == "obsolete"


def test_validador_rechaza_documento_invalido(scan_source: ScanSource) -> None:
    doc = cbom.build(scan_source(CODE), load_kb())
    doc["components"][0]["cryptoProperties"]["assetType"] = "inventado"
    assert cbom.validation_errors(doc)
    assert cbom.validation_errors({"bomFormat": "CycloneDX"})


def test_salida_determinista(scan_source: ScanSource) -> None:
    result = scan_source(CODE)
    stamp = dt.datetime(2026, 11, 16, tzinfo=dt.UTC)
    one = cbom.dumps(
        cbom.build(
            result,
            load_kb(),
            timestamp=stamp,
            serial="urn:uuid:" + "0" * 8 + "-0000-4000-8000-" + "0" * 12,
        )
    )
    two = cbom.dumps(
        cbom.build(
            result,
            load_kb(),
            timestamp=stamp,
            serial="urn:uuid:" + "0" * 8 + "-0000-4000-8000-" + "0" * 12,
        )
    )
    assert one == two and json.loads(one)["metadata"]["timestamp"] == "2026-11-16T00:00:00Z"


def test_documento_vacio_es_valido(scan_source: ScanSource) -> None:
    doc = cbom.build(scan_source("x = 1\n"), load_kb())
    assert doc["components"] == [] and cbom.validation_errors(doc) == []
