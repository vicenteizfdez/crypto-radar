"""Motor de reglas declarativas.

El colector traduce el código a una lista de `Event` independiente del
lenguaje; las reglas YAML de `rules/` se evalúan sobre esos eventos y producen `Hit`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
from importlib import resources
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from crypto_radar.model import Confidence, ParamValue, Severity, Usage
from crypto_radar.parsers import PARSERS
from crypto_radar.values import MISSING, Missing, Name, Obj, Value

# ───────────────────────── Valores y eventos ─────────────────────────


EventKind = Literal["call", "ref", "kwarg", "prop", "assign"]


@dataclass(frozen=True)
class Event:
    """Hecho observado en el código.

    - call: llamada a `name` con `args`/`kwargs`.
    - ref: referencia a `name` sin llamarlo.
    - kwarg: argumento con nombre `name` en una llamada a `owner`; el valor es `args[0]`.
    - prop: clave `name` de un literal de diccionario/objeto; el valor es `args[0]`.
    - assign: asignación a `name`; el valor es `args[0]`.
    """

    kind: EventKind
    name: str
    line: int
    col: int
    snippet: str
    context: str = ""
    owner: str = ""
    args: tuple[Value, ...] = ()
    kwargs: Mapping[str, Value] = field(default_factory=dict)


_STRING_LITERAL = re.compile(r"""(?P<q>['"`])(?P<body>(?:\\.|(?!(?P=q)).)*)(?P=q)""")
SNIPPET_MAX = 160


def safe_snippet(line: str) -> str:
    """Fragmento de una línea para las salidas, sin el contenido de los literales de texto.

    El código escaneado puede llevar secretos escritos a mano; solo se conserva un literal si
    es un nombre de algoritmo reconocido (`'sha256'`, `'aes-128-cbc'`, `'HS256'`…).
    """

    def mask(match: re.Match[str]) -> str:
        body, quote = match.group("body"), match.group("q")
        if body and not any(parse(body) for parse in PARSERS.values()):
            return f"{quote}…{quote}"
        return match.group(0)

    return _STRING_LITERAL.sub(mask, line.strip())[:SNIPPET_MAX]


# ───────────────────────── Reglas ─────────────────────────


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgSel(_Strict):
    """Selecciona un valor del evento: argumento por nombre o posición, o el propio nombre."""

    pos: int | None = None
    kw: str | None = None
    key: str | None = None  # clave dentro de un literal de objeto
    callee: bool = False  # usa el nombre cualificado del evento


class Cond(_Strict):
    arg: ArgSel | None = None
    equals: list[str | int | bool | None] | None = None
    lt: int | None = None
    len_lt: int | None = None
    absent: bool | None = None
    context_matches: str | None = None
    owner_matches: str | None = None


class Select(_Strict):
    arg: ArgSel
    parser: str

    @model_validator(mode="after")
    def _known(self) -> Select:
        if self.parser not in PARSERS:
            raise ValueError(f"parser desconocido: {self.parser}")
        return self


class Capture(_Strict):
    pos: int | None = None
    kw: str | None = None
    key: str | None = None
    default: int | None = None


class Rule(_Strict):
    id: str
    title: str
    usage: Usage
    kind: EventKind
    names: list[str] = Field(min_length=1)
    algorithm: str | None = None
    select: Select | None = None
    where: list[Cond] = Field(default_factory=list)
    unless: list[Cond] = Field(default_factory=list)
    capture: dict[str, Capture] = Field(default_factory=dict)
    params: dict[str, ParamValue] = Field(default_factory=dict)
    confidence: Confidence = "high"
    severity: Severity | None = None
    note: str | None = None

    @model_validator(mode="after")
    def _one_source(self) -> Rule:
        if (self.algorithm is None) == (self.select is None):
            raise ValueError(f"{self.id}: indica exactamente uno de `algorithm` o `select`")
        return self


@dataclass(frozen=True)
class Hit:
    rule: Rule
    family: str
    params: dict[str, ParamValue]
    event: Event


def _pick(sel: ArgSel | Capture, ev: Event) -> Value | Missing:
    value: Value | Missing
    if isinstance(sel, ArgSel) and sel.callee:
        return Name(ev.name)
    if ev.kind in ("kwarg", "prop", "assign"):
        value = ev.args[0] if ev.args else MISSING
    elif sel.kw is not None and sel.kw in ev.kwargs:
        value = ev.kwargs[sel.kw]
    elif sel.pos is not None and sel.pos < len(ev.args):
        value = ev.args[sel.pos]
    else:
        return MISSING
    if sel.key is not None:
        return value.get(sel.key) if isinstance(value, Obj) else MISSING
    return value


def _norm(value: object) -> set[object]:
    if isinstance(value, bool) or value is None:
        return {("const", value)}
    if isinstance(value, str):
        return {value.lower()}
    if isinstance(value, Name):
        return {value.qualname.lower(), value.last.lower()}
    if isinstance(value, int):
        return {("int", value)}
    return set()


def _holds(cond: Cond, ev: Event) -> bool:
    if cond.context_matches is not None and not re.search(cond.context_matches, ev.context):
        return False
    if cond.owner_matches is not None and not re.search(cond.owner_matches, ev.owner or ev.name):
        return False
    if cond.arg is None:
        return True
    value = _pick(cond.arg, ev)
    if cond.absent is not None and isinstance(value, Missing) != cond.absent:
        return False
    if cond.equals is not None:
        wanted: set[object] = set()
        for item in cond.equals:
            wanted |= _norm(item)
        if not (_norm(value) & wanted):
            return False
    if cond.lt is not None and not (
        isinstance(value, int) and not isinstance(value, bool) and value < cond.lt
    ):
        return False
    return cond.len_lt is None or (isinstance(value, str) and len(value) < cond.len_lt)


def _name_matches(patterns: list[str], name: str) -> bool:
    return any(fnmatchcase(name, p) if "*" in p else name == p for p in patterns)


def evaluate(rules: list[Rule], events: list[Event]) -> list[Hit]:
    hits: list[Hit] = []
    seen: set[tuple[str, int, int, str]] = set()
    for ev in events:
        for rule in rules:
            if rule.kind != ev.kind or not _name_matches(rule.names, ev.name):
                continue
            if not all(_holds(c, ev) for c in rule.where):
                continue
            if any(_holds(c, ev) for c in rule.unless):
                continue
            params: dict[str, ParamValue] = dict(rule.params)
            for key, cap in rule.capture.items():
                value = _pick(cap, ev)
                if isinstance(value, Missing) and cap.default is not None:
                    value = cap.default
                if isinstance(value, (str, int)) and not isinstance(value, bool):
                    params[key] = value
            targets: list[tuple[str, dict[str, ParamValue]]] = []
            if rule.algorithm is not None:
                targets = [(rule.algorithm, {})]
            elif rule.select is not None:
                picked = _pick(rule.select.arg, ev)
                if not isinstance(picked, Missing):
                    targets = PARSERS[rule.select.parser](picked)
            for family, extra in targets:
                key4 = (rule.id, ev.line, ev.col, family)
                if key4 in seen:
                    continue
                seen.add(key4)
                hits.append(Hit(rule, family, {**params, **extra}, ev))
    return hits


class RuleFile(_Strict):
    rules: list[Rule]

    @model_validator(mode="after")
    def _unique(self) -> RuleFile:
        ids = [r.id for r in self.rules]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"ids de regla duplicados: {sorted(dupes)}")
        return self


@lru_cache(maxsize=8)
def load_rules(language: str) -> list[Rule]:
    """Carga `rules/<language>.yaml` (p. ej. `python`, `javascript`)."""
    text = resources.files("crypto_radar.rules").joinpath(f"{language}.yaml").read_text("utf-8")
    return list(RuleFile.model_validate(yaml.safe_load(text)).rules)
