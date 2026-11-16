"""Motor de riesgo: convierte coincidencias de reglas en activos y hallazgos usando la KB."""

from __future__ import annotations

import hashlib

from crypto_radar.engine import Hit
from crypto_radar.kb import Algorithm, Kind, KnowledgeBase
from crypto_radar.model import (
    SEVERITY_ORDER,
    AssetKind,
    Classification,
    Confidence,
    CryptoAsset,
    Finding,
    Location,
    ParamValue,
    Severity,
    Usage,
)

_ASSET_KIND: dict[Kind, AssetKind] = {"protocol": "protocol"}


def asset_id(path: str, line: int | None, col: int | None, rule_id: str, algorithm_id: str) -> str:
    raw = f"{path}:{line}:{col}:{rule_id}:{algorithm_id}".encode()
    return "ca-" + hashlib.sha256(raw).hexdigest()[:16]


def severity_for(classification: list[Classification], usage: Usage) -> Severity:
    """Gravedad por defecto. El riesgo solo cuántico pesa más si protege confidencialidad
    (el tráfico o los datos cifrados se pueden guardar hoy y descifrar más adelante)."""
    if "obsolete" in classification:
        return "high"
    if "weak_today" in classification:
        return "medium"
    if "quantum_vulnerable" in classification:
        return "low" if usage == "signature" else "medium"
    return "info"


def _max(a: Severity, b: Severity) -> Severity:
    return a if SEVERITY_ORDER.index(a) >= SEVERITY_ORDER.index(b) else b


def make(
    kb: KnowledgeBase,
    *,
    algorithm: Algorithm,
    rule_id: str,
    usage: Usage,
    location: Location,
    params: dict[str, ParamValue],
    confidence: Confidence = "high",
    severity: Severity | None = None,
    note: str | None = None,
    kind: AssetKind | None = None,
    name: str | None = None,
) -> tuple[CryptoAsset, Finding]:
    """Activo + hallazgo para una entrada de la KB observada en `location`."""
    aid = asset_id(location.path, location.line, location.column, rule_id, algorithm.id)
    asset = CryptoAsset(
        id=aid,
        kind=kind or _ASSET_KIND.get(algorithm.kind, "algorithm"),
        name=name or algorithm.name,
        algorithm_id=algorithm.id,
        params=params,
        location=location,
        usage=usage,
    )
    base = severity_for(algorithm.classification, usage)
    is_ok = algorithm.classification == ["ok"]
    rationale = algorithm.rationale if not note or is_ok else f"{algorithm.rationale} {note}"
    finding = Finding(
        asset_id=aid,
        rule_id=rule_id,
        classification=list(algorithm.classification),
        severity=base if is_ok or severity is None else _max(base, severity),
        rationale=rationale,
        recommendation=algorithm.replacement,
        references=kb.reference_urls(algorithm),
        confidence=confidence,
    )
    return asset, finding


def from_hits(
    kb: KnowledgeBase, hits: list[Hit], path: str
) -> tuple[list[CryptoAsset], list[Finding], list[str]]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    unknown: list[str] = []
    for hit in hits:
        algorithm = kb.resolve(hit.family, hit.params)
        if algorithm is None:
            unknown.append(f"{path}:{hit.event.line}: la KB no conoce «{hit.family}»")
            continue
        location = Location(
            path=path, line=hit.event.line, column=hit.event.col, snippet=hit.event.snippet
        )
        asset, finding = make(
            kb,
            algorithm=algorithm,
            rule_id=hit.rule.id,
            usage=hit.rule.usage,
            location=location,
            params=hit.params,
            confidence=hit.rule.confidence,
            severity=hit.rule.severity,
            note=hit.rule.note,
        )
        assets.append(asset)
        findings.append(finding)
    return assets, findings, unknown
