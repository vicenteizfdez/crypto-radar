"""Valores estáticos que los colectores extraen del código."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Name:
    """Referencia a un nombre cualificado (p. ej. `Crypto.Cipher.AES.MODE_ECB`)."""

    qualname: str

    @property
    def last(self) -> str:
        return self.qualname.rsplit(".", 1)[-1]


@dataclass(frozen=True)
class Obj:
    """Literal de diccionario u objeto con claves constantes."""

    items: tuple[tuple[str, Value], ...]

    def get(self, key: str) -> Value | Missing:
        for k, v in self.items:
            if k == key:
                return v
        return MISSING


class Unknown:
    """Valor que no se puede determinar estáticamente."""

    def __repr__(self) -> str:
        return "UNKNOWN"


class Missing:
    def __repr__(self) -> str:
        return "MISSING"


UNKNOWN = Unknown()
MISSING = Missing()

type Value = str | int | float | bool | Name | Obj | Unknown | tuple[Value, ...] | None
