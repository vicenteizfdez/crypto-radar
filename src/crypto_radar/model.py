"""Modelo de datos: activo criptográfico, hallazgo."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Classification = Literal["obsolete", "weak_today", "quantum_vulnerable", "ok"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Confidence = Literal["high", "medium", "low"]
AssetKind = Literal["algorithm", "protocol", "certificate", "key", "library"]
Usage = Literal[
    "key_exchange",
    "signature",
    "encryption",
    "hash",
    "kdf",
    "mac",
    "rng",
    "tls",
    "other",
]
ParamValue = str | int | bool

SEVERITY_ORDER: tuple[Severity, ...] = ("info", "low", "medium", "high", "critical")
CLASSIFICATION_ORDER: tuple[Classification, ...] = (
    "obsolete",
    "weak_today",
    "quantum_vulnerable",
    "ok",
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Location(_Strict):
    """Dónde está el activo: fichero:línea, host:puerto o paquete@versión."""

    kind: Literal["file", "host", "package"] = "file"
    path: str
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=0)
    snippet: str | None = None

    def display(self) -> str:
        return f"{self.path}:{self.line}" if self.line is not None else self.path


class CryptoAsset(_Strict):
    id: str
    kind: AssetKind
    name: str
    algorithm_id: str | None = None  # id de la entrada de la KB, si se resolvió
    params: dict[str, ParamValue] = Field(default_factory=dict)
    location: Location
    usage: Usage


class Finding(_Strict):
    asset_id: str
    rule_id: str
    classification: list[Classification] = Field(min_length=1)
    severity: Severity
    rationale: str
    recommendation: str
    references: list[str]
    confidence: Confidence


class Suppression(_Strict):
    """Hallazgo silenciado en línea con motivo obligatorio."""

    rule_id: str
    location: Location
    reason: str


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    root: str
    assets: list[CryptoAsset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    suppressions: list[Suppression] = Field(default_factory=list)
    invalid_suppressions: list[Location] = Field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = Field(default_factory=list)

    def asset(self, asset_id: str) -> CryptoAsset:
        for a in self.assets:
            if a.id == asset_id:
                return a
        raise KeyError(asset_id)

    def extend(self, other: ScanResult) -> None:
        self.assets.extend(other.assets)
        self.findings.extend(other.findings)
        self.suppressions.extend(other.suppressions)
        self.invalid_suppressions.extend(other.invalid_suppressions)
        self.files_scanned += other.files_scanned
        self.errors.extend(other.errors)

    def counts(self) -> dict[Classification, int]:
        """Recuento de hallazgos por clasificación (un hallazgo puede sumar en varias)."""
        out: dict[Classification, int] = dict.fromkeys(CLASSIFICATION_ORDER, 0)
        for f in self.findings:
            for c in f.classification:
                out[c] += 1
        return out
