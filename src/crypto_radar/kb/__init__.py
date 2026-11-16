"""Base de conocimiento criptográfica: carga, validación y resolución por familia y parámetros."""

from __future__ import annotations

import datetime as dt
from functools import lru_cache
from importlib import resources
from typing import Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from crypto_radar.model import Classification, ParamValue

QuantumStatus = Literal["shor_broken", "grover_reduced", "pq_safe", "n/a"]
NistStatus = Literal["approved", "deprecated", "disallowed", "not_approved"]
Kind = Literal[
    "hash",
    "block-cipher",
    "stream-cipher",
    "aead",
    "mode",
    "pke",
    "signature",
    "key-agree",
    "kem",
    "kdf",
    "password-hash",
    "mac",
    "rng",
    "protocol",
    "config",
]

# Solo organismos de estandarización o la documentación oficial del propio proyecto.
OFFICIAL_HOSTS: frozenset[str] = frozenset(
    {
        "csrc.nist.gov",
        "nvlpubs.nist.gov",
        "nvd.nist.gov",
        "www.rfc-editor.org",
        "cheatsheetseries.owasp.org",
        "docs.python.org",
        "developer.mozilla.org",
    }
)
MAX_REVIEW_AGE_DAYS = 365


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Source(_Strict):
    title: str
    url: str
    published: str  # tal como lo publica la fuente: AAAA-MM-DD o AAAA-MM
    status: Literal["final", "withdrawn", "rfc", "guide"]

    @property
    def host(self) -> str:
        return urlparse(self.url).hostname or ""


class Reference(_Strict):
    source: str
    note: str | None = None


class Selector(_Strict):
    """Elige esta entrada dentro de su familia según un parámetro numérico del activo."""

    param: str
    min: int | None = None
    max: int | None = None

    def matches(self, params: dict[str, ParamValue]) -> bool:
        value = params.get(self.param)
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        return (self.min is None or value >= self.min) and (self.max is None or value <= self.max)


class Algorithm(_Strict):
    id: str
    name: str
    family: str
    kind: Kind
    classical_security_bits: int | None = None
    quantum_status: QuantumStatus
    nist_status: NistStatus
    classification: list[Classification] = Field(min_length=1)
    replacement: str
    rationale: str
    references: list[Reference] = Field(min_length=1)
    last_reviewed: dt.date
    selector: Selector | None = None
    family_default: bool = False

    @model_validator(mode="after")
    def _coherent(self) -> Algorithm:
        quantum = "quantum_vulnerable" in self.classification
        if quantum != (self.quantum_status == "shor_broken"):
            raise ValueError(f"{self.id}: quantum_vulnerable debe coincidir con shor_broken")
        if "ok" in self.classification and len(self.classification) > 1:
            raise ValueError(f"{self.id}: 'ok' no se combina con otras clasificaciones")
        if self.selector is not None and self.family_default:
            raise ValueError(f"{self.id}: selector y family_default son excluyentes")
        return self


class KnowledgeBase(_Strict):
    schema_version: int
    sources: dict[str, Source]
    algorithms: list[Algorithm]

    @model_validator(mode="after")
    def _integrity(self) -> KnowledgeBase:
        ids = [a.id for a in self.algorithms]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"ids duplicados en la KB: {sorted(dupes)}")
        for a in self.algorithms:
            for ref in a.references:
                if ref.source not in self.sources:
                    raise ValueError(f"{a.id}: fuente desconocida {ref.source!r}")
        return self

    def get(self, algorithm_id: str) -> Algorithm:
        for a in self.algorithms:
            if a.id == algorithm_id:
                return a
        raise KeyError(algorithm_id)

    def has(self, algorithm_id: str) -> bool:
        return any(a.id == algorithm_id for a in self.algorithms)

    def resolve(self, family_or_id: str, params: dict[str, ParamValue]) -> Algorithm | None:
        """Entrada concreta para una familia (p. ej. `rsa` + key_bits=1024 → `rsa-lt-2048`).

        Orden: selector que casa con los parámetros → entrada por defecto de la familia →
        id exacto. Devuelve None si la KB no conoce el algoritmo.
        """
        members = [a for a in self.algorithms if a.family == family_or_id]
        for a in members:
            if a.selector is not None and a.selector.matches(params):
                return a
        for a in members:
            if a.family_default:
                return a
        for a in self.algorithms:
            if a.id == family_or_id:
                return a
        return None

    def reference_urls(self, algorithm: Algorithm) -> list[str]:
        return [self.sources[r.source].url for r in algorithm.references]

    def stale(self, today: dt.date, max_age_days: int = MAX_REVIEW_AGE_DAYS) -> list[Algorithm]:
        return [a for a in self.algorithms if (today - a.last_reviewed).days > max_age_days]

    def unofficial_sources(self) -> list[str]:
        return sorted(k for k, s in self.sources.items() if s.host not in OFFICIAL_HOSTS)


@lru_cache(maxsize=1)
def load_kb() -> KnowledgeBase:
    text = resources.files("crypto_radar.kb").joinpath("algorithms.yaml").read_text("utf-8")
    return KnowledgeBase.model_validate(yaml.safe_load(text))
