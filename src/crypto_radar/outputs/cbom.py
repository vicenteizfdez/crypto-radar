"""Salida CBOM: CycloneDX 1.6 en JSON, validado contra el esquema oficial incluido."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from functools import lru_cache
from importlib import resources
from pathlib import PurePosixPath
from typing import Any

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from crypto_radar import __version__
from crypto_radar.kb import Algorithm, Kind, KnowledgeBase
from crypto_radar.model import CryptoAsset, ScanResult, Usage

_SCHEMAS = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")

_PRIMITIVE: dict[Kind, str] = {
    "hash": "hash",
    "block-cipher": "block-cipher",
    "stream-cipher": "stream-cipher",
    "aead": "ae",
    "mode": "block-cipher",
    "pke": "pke",
    "signature": "signature",
    "key-agree": "key-agree",
    "kem": "kem",
    "kdf": "kdf",
    "password-hash": "kdf",
    "mac": "mac",
    "rng": "drbg",
    "config": "other",
}
_FUNCTIONS: dict[Usage, list[str]] = {
    "hash": ["digest"],
    "encryption": ["encrypt", "decrypt"],
    "signature": ["sign", "verify"],
    "key_exchange": ["keygen"],
    "kdf": ["keyderive"],
    "mac": ["tag"],
    "rng": ["generate"],
}
_CBOM_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}
_PROTOCOL_VERSION = {
    "sslv2": ("tls", "SSL 2.0"),
    "sslv3": ("tls", "SSL 3.0"),
    "tls1.0": ("tls", "1.0"),
    "tls1.1": ("tls", "1.1"),
    "tls1.2": ("tls", "1.2"),
    "tls1.3": ("tls", "1.3"),
}


@lru_cache(maxsize=1)
def _validator() -> Draft7Validator:
    base = resources.files("crypto_radar.outputs").joinpath("schema")
    docs = {name: json.loads(base.joinpath(name).read_text("utf-8")) for name in _SCHEMAS}
    registry: Registry[Any] = Registry().with_resources(
        (doc["$id"], Resource.from_contents(doc)) for doc in docs.values()
    )
    return Draft7Validator(docs[_SCHEMAS[0]], registry=registry)


def validation_errors(document: dict[str, Any]) -> list[str]:
    """Errores frente al esquema oficial CycloneDX 1.6 (lista vacía = válido)."""
    return [
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message}"
        for e in sorted(_validator().iter_errors(document), key=lambda e: list(e.absolute_path))
    ]


def _crypto_properties(asset: CryptoAsset, algo: Algorithm) -> dict[str, Any]:
    if algo.kind == "protocol":
        kind, version = _PROTOCOL_VERSION.get(algo.id, ("other", algo.name))
        return {"assetType": "protocol", "protocolProperties": {"type": kind, "version": version}}
    props: dict[str, Any] = {"primitive": _PRIMITIVE[algo.kind]}
    key_bits = asset.params.get("key_bits")
    if isinstance(key_bits, int):
        props["parameterSetIdentifier"] = str(key_bits)
    mode = algo.id if algo.kind == "mode" else asset.params.get("mode")
    if isinstance(mode, str):
        props["mode"] = mode if mode in _CBOM_MODES else "other"
    curve = asset.params.get("curve")
    if isinstance(curve, str):
        props["curve"] = curve
    if asset.usage in _FUNCTIONS:
        props["cryptoFunctions"] = _FUNCTIONS[asset.usage]
    if algo.classical_security_bits is not None:
        props["classicalSecurityLevel"] = algo.classical_security_bits
    if algo.quantum_status == "shor_broken":
        props["nistQuantumSecurityLevel"] = 0
    return {"assetType": "algorithm", "algorithmProperties": props}


def _group_key(asset: CryptoAsset) -> str:
    params = json.dumps(asset.params, sort_keys=True, ensure_ascii=False)
    return f"{asset.kind}|{asset.algorithm_id or asset.name}|{params}"


def _occurrence(asset: CryptoAsset, rule_id: str | None) -> dict[str, Any]:
    occ: dict[str, Any] = {"location": asset.location.path}
    if asset.location.line is not None:
        occ["line"] = asset.location.line
    if asset.location.column is not None:
        occ["offset"] = asset.location.column
    if rule_id:
        occ["additionalContext"] = rule_id
    return occ


def build(
    result: ScanResult,
    kb: KnowledgeBase,
    *,
    timestamp: dt.datetime | None = None,
    serial: str | None = None,
) -> dict[str, Any]:
    """Documento CycloneDX 1.6: un componente por algoritmo+parámetros, con sus apariciones."""
    rule_of = {f.asset_id: f.rule_id for f in result.findings}
    groups: dict[str, list[CryptoAsset]] = {}
    for asset in result.assets:
        groups.setdefault(_group_key(asset), []).append(asset)

    components: list[dict[str, Any]] = []
    for key in sorted(groups):
        members = groups[key]
        first = members[0]
        ref = "crypto-radar:" + hashlib.sha256(key.encode()).hexdigest()[:16]
        if first.kind == "library":
            component: dict[str, Any] = {"type": "library", "bom-ref": ref, "name": first.name}
            version = first.params.get("version")
            if isinstance(version, str) and version:
                component["version"] = version
            purl = first.params.get("purl")
            if isinstance(purl, str):
                component["purl"] = purl
            props: list[dict[str, str]] = []
        else:
            if first.algorithm_id is None:
                continue
            algo = kb.get(first.algorithm_id)
            component = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": first.name,
                "cryptoProperties": _crypto_properties(first, algo),
            }
            props = [
                {"name": "crypto-radar:kb-id", "value": algo.id},
                {"name": "crypto-radar:classification", "value": ",".join(algo.classification)},
                {"name": "crypto-radar:quantum-status", "value": algo.quantum_status},
                {"name": "crypto-radar:nist-status", "value": algo.nist_status},
                {"name": "crypto-radar:replacement", "value": algo.replacement},
            ]
        component["evidence"] = {
            "occurrences": [_occurrence(a, rule_of.get(a.id)) for a in members]
        }
        if props:
            component["properties"] = props
        components.append(component)

    now = timestamp or dt.datetime.now(dt.UTC)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {"type": "application", "name": "crypto-radar", "version": __version__}
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "crypto-radar:root",
                "name": PurePosixPath(result.root.replace("\\", "/")).name or "proyecto",
            },
        },
        "components": components,
    }


def dumps(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
