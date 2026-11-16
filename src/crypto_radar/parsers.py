"""Intérpretes de valores: convierten un argumento o nombre en entradas de la KB.

Cada intérprete recibe un `Value` y devuelve una lista de `(familia, parámetros)`. Una lista
vacía significa «no sé qué algoritmo es»: la regla no produce hallazgo.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from crypto_radar.model import ParamValue
from crypto_radar.values import Name, Value

Target = tuple[str, dict[str, ParamValue]]
Parser = Callable[[Value], list[Target]]


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _candidates(value: Value) -> list[str]:
    """Textos a probar, del más específico al menos: componentes del nombre de derecha a izq."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, Name):
        return list(reversed(value.qualname.split(".")))
    return []


_HASHES: dict[str, str] = {
    "md2": "md2",
    "md4": "md4",
    "md5": "md5",
    "sha": "sha1",
    "sha1": "sha1",
    "sha224": "sha224",
    "sha512224": "sha224",
    "sha256": "sha256",
    "sha512256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
    "sha3224": "sha3",
    "sha3256": "sha3",
    "sha3384": "sha3",
    "sha3512": "sha3",
    "sha3": "sha3",
    "shake128": "shake",
    "shake256": "shake",
    "blake2b": "blake2",
    "blake2s": "blake2",
    "blake2b512": "blake2",
    "blake2s256": "blake2",
}


def _hash_family(value: Value, *, strip_hmac: bool = False) -> str | None:
    for text in _candidates(value):
        key = _squash(text)
        if strip_hmac and key.startswith("hmac"):
            key = key[4:]
        if key in _HASHES:
            return _HASHES[key]
    return None


def hash_name(value: Value) -> list[Target]:
    family = _hash_family(value)
    return [(family, {})] if family else []


_HMAC: dict[str, str] = {
    "md5": "hmac-md5",
    "sha1": "hmac-sha1",
    "sha224": "hmac-sha2",
    "sha256": "hmac-sha2",
    "sha384": "hmac-sha2",
    "sha512": "hmac-sha2",
}


def hmac_hash(value: Value) -> list[Target]:
    family = _hash_family(value, strip_hmac=True)
    target = _HMAC.get(family or "")
    return [(target, {})] if target else []


_CIPHERS: dict[str, Target] = {
    "des3": ("3des", {}),
    "tripledes": ("3des", {}),
    "3des": ("3des", {}),
    "desede3": ("3des", {}),
    "desede": ("3des", {}),
    "des": ("des", {}),
    "arc4": ("rc4", {}),
    "rc4": ("rc4", {}),
    "arcfour": ("rc4", {}),
    "blowfish": ("blowfish", {}),
    "bf": ("blowfish", {}),
    "aes": ("aes", {}),
    "rijndael": ("aes", {}),
    "chacha20poly1305": ("chacha20-poly1305", {}),
    "xchacha20poly1305": ("chacha20-poly1305", {}),
    "fernet": ("aes", {"key_bits": 128, "mode": "cbc+hmac"}),
}


def cipher_name(value: Value) -> list[Target]:
    for text in _candidates(value):
        key = _squash(text)
        if key == "aesgcm":
            return [("aes", {"mode": "gcm"}), ("gcm", {})]
        if key in _CIPHERS:
            family, params = _CIPHERS[key]
            return [(family, dict(params))]
    return []


_MODES_IN_KB = {"ecb", "cbc", "gcm"}
_MODES = {"ecb", "cbc", "gcm", "ctr", "cfb", "ofb", "ccm", "xts", "ocb"}


def cipher_mode(value: Value) -> list[Target]:
    for text in _candidates(value):
        key = _squash(text).removeprefix("mode")
        if key in _MODES_IN_KB:
            return [(key, {})]
        if key in _MODES:
            return []
    return []


_OPENSSL_TOKENS = _MODES | {
    *("aes", "aes128", "aes192", "aes256", "128", "192", "256"),
    *("des", "des3", "3des", "desx", "ede", "ede3", "rc4", "40", "bf", "blowfish"),
    *("chacha20", "xchacha20", "poly1305", "hmac", "sha1", "sha256", "wrap", "cfb1", "cfb8"),
}


def openssl_cipher(value: Value) -> list[Target]:
    """Nombres de cifrado de OpenSSL/Node: `aes-128-cbc`, `des-ede3-cbc`, `rc4`, `bf-cbc`…"""
    if not isinstance(value, str):
        return []
    text = value.lower().removeprefix("id-")
    tokens = [t for t in re.split(r"[-_]", text) if t]
    if not tokens or any(t not in _OPENSSL_TOKENS for t in tokens):
        return []
    mode = next((t for t in tokens if t in _MODES), None)
    if tokens[0] in ("chacha20", "xchacha20"):
        return [("chacha20-poly1305", {})] if "poly1305" in tokens else []
    m = re.match(r"aes-?(128|192|256)", text)
    if m or tokens[0] == "aes":
        params: dict[str, ParamValue] = {}
        if m:
            params["key_bits"] = int(m.group(1))
        if mode:
            params["mode"] = mode
        out: list[Target] = [("aes", params)]
        if mode in _MODES_IN_KB:
            out.append((mode, {}))
        return out
    if tokens[0] in ("des3", "3des") or tokens[:2] in (["des", "ede"], ["des", "ede3"]):
        return [("3des", {"mode": mode} if mode else {})]
    if tokens[0] in ("des", "desx"):
        return [("des", {"mode": mode} if mode else {})]
    if tokens[0] == "rc4":
        return [("rc4", {})]
    if tokens[0] in ("bf", "blowfish"):
        return [("blowfish", {"mode": mode} if mode else {})]
    return []


def jwt_alg(value: Value) -> list[Target]:
    """Algoritmos JWA (RFC 7518): `none`, `HS256`, `RS256`, `ES256`, `EdDSA`…"""
    items = value if isinstance(value, tuple) else (value,)
    out: list[Target] = []
    for item in items:
        if not isinstance(item, str):
            continue
        alg = item.lower()
        params: dict[str, ParamValue] = {"jwt_alg": item}
        if alg == "none":
            out.append(("jwt-none", params))
        elif alg == "eddsa":
            out.append(("eddsa", params))
        elif m := re.fullmatch(r"(hs|rs|ps|es)(256k?|384|512)", alg):
            family = {"hs": "hmac-sha2", "rs": "rsa", "ps": "rsa", "es": "ecdsa"}[m.group(1)]
            out.append((family, params))
    return out


def ec_curve(value: Value) -> list[Target]:
    """Curva elíptica: menos de 224 bits es prohibida; el resto, vulnerable solo al cuántico."""
    for text in _candidates(value):
        key = _squash(text)
        if len(key) > 16:
            continue
        if key in ("ed25519", "ed448"):
            return [("eddsa", {"curve": text})]
        if "25519" in key or "448" in key:
            return [("x25519", {"curve": text})]
        m = re.search(r"(?:sec[pt]|prime|brainpoolp|nistp|^p)(\d{3})", key)
        if m:
            family = "ec-weak-curve" if int(m.group(1)) < 224 else "ecdh"
            return [(family, {"curve": text})]
    return []


def tls_version(value: Value) -> list[Target]:
    for text in _candidates(value):
        key = _squash(text)
        key = key.removeprefix("protocol")
        for suffix in ("clientmethod", "servermethod", "method"):
            key = key.removesuffix(suffix)
        table = {
            "sslv2": "sslv2",
            "sslv3": "sslv3",
            "tlsv1": "tls1.0",
            "tlsv10": "tls1.0",
            "tls1": "tls1.0",
            "tls10": "tls1.0",
            "tlsv11": "tls1.1",
            "tls11": "tls1.1",
            "tlsv12": "tls1.2",
            "tls12": "tls1.2",
            "tlsv13": "tls1.3",
            "tls13": "tls1.3",
        }
        if key in table:
            return [(table[key], {})]
    return []


PARSERS: dict[str, Parser] = {
    "hash_name": hash_name,
    "hmac_hash": hmac_hash,
    "cipher_name": cipher_name,
    "cipher_mode": cipher_mode,
    "openssl_cipher": openssl_cipher,
    "jwt_alg": jwt_alg,
    "ec_curve": ec_curve,
    "tls_version": tls_version,
}
