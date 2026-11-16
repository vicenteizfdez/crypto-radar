"""toda entrada de la KB tiene fuente oficial y fecha de revisión vigente."""

from __future__ import annotations

import datetime as dt

import pytest
from pydantic import ValidationError

from crypto_radar.kb import (
    MAX_REVIEW_AGE_DAYS,
    OFFICIAL_HOSTS,
    Algorithm,
    KnowledgeBase,
    load_kb,
)

KB = load_kb()


def test_al_menos_40_algoritmos() -> None:
    assert len(KB.algorithms) >= 40


@pytest.mark.parametrize("algo", KB.algorithms, ids=lambda a: a.id)
def test_cada_entrada_tiene_fuente_oficial_y_fecha(algo: Algorithm) -> None:
    assert algo.references, f"{algo.id} no cita ninguna fuente"
    for ref in algo.references:
        source = KB.sources[ref.source]
        assert source.url.startswith("https://")
        assert source.host in OFFICIAL_HOSTS, f"{algo.id}: {source.host} no es fuente oficial"
        assert source.published
    age = (dt.date.today() - algo.last_reviewed).days
    assert age >= 0, f"{algo.id}: fecha de revisión en el futuro"
    assert age <= MAX_REVIEW_AGE_DAYS, f"{algo.id}: {age} días sin revisar (máx. 12 meses)"
    assert algo.rationale.strip() and algo.replacement.strip()


def test_no_hay_fuentes_huerfanas() -> None:
    usadas = {r.source for a in KB.algorithms for r in a.references}
    assert set(KB.sources) == usadas


def test_stale_detecta_entradas_caducadas() -> None:
    futuro = max(a.last_reviewed for a in KB.algorithms) + dt.timedelta(days=366)
    assert len(KB.stale(futuro)) == len(KB.algorithms)
    assert KB.stale(min(a.last_reviewed for a in KB.algorithms)) == []


def test_cada_familia_resuelve_sin_ambiguedad() -> None:
    for family in {a.family for a in KB.algorithms}:
        members = [a for a in KB.algorithms if a.family == family]
        assert sum(a.family_default for a in members) <= 1
        if len(members) > 1:
            assert all(a.selector or a.family_default for a in members), family


@pytest.mark.parametrize(
    ("family", "params", "expected"),
    [
        ("rsa", {"key_bits": 1024}, "rsa-lt-2048"),
        ("rsa", {"key_bits": 2048}, "rsa-2048"),
        ("rsa", {"key_bits": 4096}, "rsa-3072"),
        ("rsa", {}, "rsa"),
        ("aes", {"key_bits": 128}, "aes-128"),
        ("aes", {"key_bits": 256}, "aes-256"),
        ("aes", {}, "aes"),
        ("dh", {"key_bits": 1024}, "dh-lt-2048"),
        ("dh", {"key_bits": 4096}, "dh"),
        ("pbkdf2", {"iterations": 1000}, "pbkdf2-low-iter"),
        ("pbkdf2", {"iterations": 600_000}, "pbkdf2"),
        ("md5", {}, "md5"),
    ],
)
def test_resolve(family: str, params: dict[str, int], expected: str) -> None:
    algo = KB.resolve(family, dict(params))
    assert algo is not None and algo.id == expected


def test_resolve_desconocido() -> None:
    assert KB.resolve("no-existe", {}) is None


# ── Reglas de clasificación ──


def test_enmienda_aes128_es_aceptable() -> None:
    aes = KB.get("aes-128")
    assert aes.classification == ["ok"] and aes.nist_status == "approved"
    assert any(r.source == "NIST-IR-8547" for r in aes.references)


def test_enmienda_transicion_2030_2035_cita_ir8547() -> None:
    for algo_id in ("rsa-2048", "rsa-3072", "ecdsa", "eddsa", "dh", "ecdh"):
        algo = KB.get(algo_id)
        assert algo.classification == ["quantum_vulnerable"]
        assert any(r.source == "NIST-IR-8547" for r in algo.references), algo_id


def test_enmienda_fips206_no_se_cita_como_publicado() -> None:
    assert not any("206" in key for key in KB.sources)
    assert KB.get("fn-dsa").nist_status == "not_approved"


def test_enmienda_hibridos_citan_rfc_publicados() -> None:
    assert KB.get("x25519mlkem768").references[0].source == "RFC-10024"
    assert KB.get("ssh-mlkem-hybrid").references[0].source == "RFC-10042"
    assert KB.get("tls1.3").references[0].source == "RFC-9846"


def test_enmienda_sp800_131a_vigente_es_rev2() -> None:
    assert "/r2/" in KB.sources["SP-800-131A-R2"].url
    assert "/r5/" in KB.sources["SP-800-57-P1-R5"].url


# ── Validación del propio esquema ──


def _entry(**over: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "x",
        "name": "X",
        "family": "x",
        "kind": "hash",
        "quantum_status": "n/a",
        "nist_status": "approved",
        "classification": ["ok"],
        "replacement": "r",
        "rationale": "r",
        "references": [{"source": "S"}],
        "last_reviewed": "2026-11-16",
    }
    base.update(over)
    return base


_SOURCES = {
    "S": {"title": "t", "url": "https://csrc.nist.gov/x", "published": "2026", "status": "final"}
}


def test_rechaza_entrada_sin_fuente() -> None:
    with pytest.raises(ValidationError):
        KnowledgeBase.model_validate(
            {"schema_version": 1, "sources": _SOURCES, "algorithms": [_entry(references=[])]}
        )


def test_rechaza_fuente_inexistente() -> None:
    with pytest.raises(ValidationError):
        KnowledgeBase.model_validate(
            {
                "schema_version": 1,
                "sources": _SOURCES,
                "algorithms": [_entry(references=[{"source": "NOPE"}])],
            }
        )


def test_rechaza_incoherencia_cuantica() -> None:
    with pytest.raises(ValidationError):
        KnowledgeBase.model_validate(
            {
                "schema_version": 1,
                "sources": _SOURCES,
                "algorithms": [_entry(quantum_status="shor_broken")],
            }
        )


def test_fuente_no_oficial_se_detecta() -> None:
    kb = KnowledgeBase.model_validate(
        {
            "schema_version": 1,
            "sources": {"S": {**_SOURCES["S"], "url": "https://blog.example.com/x"}},
            "algorithms": [_entry()],
        }
    )
    assert kb.unofficial_sources() == ["S"]
