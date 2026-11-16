"""Supresiones en línea con motivo obligatorio.

Sintaxis, en un comentario de la misma línea que el hallazgo o de la línea anterior:

    # crypto-radar: ignore[PY-HASH-HASHLIB] huella de caché, no es un uso de seguridad

Sin motivo (al menos 5 caracteres) la supresión no se aplica y se informa de ella.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_DIRECTIVE = re.compile(r"crypto-radar:\s*ignore\[([^\]]*)\](.*)")
_COMMENT_ONLY = re.compile(r"^\s*(#|//|/\*|\*|<!--|;)")
MIN_REASON_LEN = 5


@dataclass(frozen=True)
class Directive:
    line: int
    rule_ids: frozenset[str]
    reason: str

    @property
    def valid(self) -> bool:
        return len(self.reason) >= MIN_REASON_LEN and bool(self.rule_ids)


def parse_directives(source: str) -> dict[int, list[Directive]]:
    """Directivas por número de línea al que se aplican (base 1)."""
    out: dict[int, list[Directive]] = {}
    for number, text in enumerate(source.splitlines(), start=1):
        match = _DIRECTIVE.search(text)
        if not match:
            continue
        ids = frozenset(i.strip() for i in match.group(1).split(",") if i.strip())
        reason = match.group(2).strip().removesuffix("*/").removesuffix("-->").strip(" \t:-—")
        directive = Directive(number, ids, reason)
        out.setdefault(number, []).append(directive)
        if _COMMENT_ONLY.match(text):
            out.setdefault(number + 1, []).append(directive)
    return out


def find(
    directives: dict[int, list[Directive]], line: int | None, rule_id: str
) -> Directive | None:
    if line is None:
        return None
    for directive in directives.get(line, []):
        if rule_id in directive.rule_ids:
            return directive
    return None
