"""Cliente HTTP de ejemplo con fallos deliberados."""

import hashlib
import ssl

import requests


def fetch(url: str) -> bytes:
    return requests.get(url, verify=False, timeout=10).content


def legacy_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    context.check_hostname = False
    return context


def object_id(blob: bytes) -> str:
    # crypto-radar: ignore[PY-HASH-HASHLIB] identificador de objeto al estilo git, no es un uso de seguridad
    return hashlib.sha1(blob).hexdigest()


def fingerprint(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()  # crypto-radar: ignore[PY-HASH-HASHLIB]
