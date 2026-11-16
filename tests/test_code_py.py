"""Colector Python: cada caso es un fragmento y los ids de la KB que debe producir."""

from __future__ import annotations

import pytest

from tests.conftest import ScanSource, kb_ids

CASES: list[tuple[str, str, list[str]]] = [
    ("md5", "import hashlib\nhashlib.md5(b'x')", ["md5"]),
    ("alias de módulo", "import hashlib as h\nh.sha1(b'x')", ["sha1"]),
    ("from import", "from hashlib import md5\nmd5(b'x')", ["md5"]),
    ("from import con alias", "from hashlib import sha1 as s\ns(b'x')", ["sha1"]),
    ("hashlib.new", "import hashlib\nhashlib.new('MD5', b'x')", ["md5"]),
    ("hashlib.new seguro", "import hashlib\nhashlib.new('sha256')", ["sha256"]),
    ("usedforsecurity=False", "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)", []),
    ("sha256 es inventario", "import hashlib\nhashlib.sha256(b'x')", ["sha256"]),
    ("no es hashlib", "class H:\n    def md5(self): ...\nH().md5()", []),
    ("función propia llamada md5", "def md5(x): return x\nmd5(1)", []),
    ("pycryptodome md5", "from Crypto.Hash import MD5\nMD5.new(b'x')", ["md5"]),
    ("pycryptodomex", "from Cryptodome.Hash import SHA1\nSHA1.new()", ["sha1"]),
    (
        "cryptography sha1",
        "from cryptography.hazmat.primitives import hashes\nhashes.Hash(hashes.SHA1())",
        ["sha1"],
    ),
    ("hmac sha1", "import hmac, hashlib\nhmac.new(b'k', b'm', hashlib.sha1)", ["hmac-sha1"]),
    ("hmac md5 por nombre", "import hmac\nhmac.new(b'k', b'm', digestmod='md5')", ["hmac-md5"]),
    ("hmac sha256", "import hmac\nhmac.new(b'k', b'm', 'sha256')", ["hmac-sha2"]),
    ("des", "from Crypto.Cipher import DES\nDES.new(k, DES.MODE_CBC)", ["des"]),
    ("3des", "from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)", ["3des"]),
    ("rc4", "from Crypto.Cipher import ARC4\nARC4.new(k)", ["rc4"]),
    ("blowfish", "from Crypto.Cipher import Blowfish\nBlowfish.new(k, 1)", ["blowfish"]),
    ("aes ecb", "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)", ["aes", "ecb"]),
    ("aes gcm", "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)", ["aes", "gcm"]),
    ("aes ctr", "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_CTR)", ["aes"]),
    (
        "cryptography 3des + cbc",
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "Cipher(algorithms.TripleDES(k), modes.CBC(iv))",
        ["3des", "cbc"],
    ),
    (
        "cryptography aesgcm",
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(k)",
        ["aes", "gcm"],
    ),
    (
        "rsa 1024",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(65537, 1024)",
        ["rsa-lt-2048"],
    ),
    (
        "rsa 4096 por nombre",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=4096)",
        ["rsa-3072"],
    ),
    (
        "rsa con constante",
        "from cryptography.hazmat.primitives.asymmetric import rsa\nBITS = 1024\n"
        "rsa.generate_private_key(65537, BITS)",
        ["rsa-lt-2048"],
    ),
    (
        "rsa con tamaño desconocido",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "def f(bits):\n    return rsa.generate_private_key(65537, bits)",
        ["rsa"],
    ),
    (
        "constante reasignada no se propaga",
        "from cryptography.hazmat.primitives.asymmetric import rsa\nBITS = 1024\nBITS = 4096\n"
        "rsa.generate_private_key(65537, BITS)",
        ["rsa"],
    ),
    ("pycryptodome rsa", "from Crypto.PublicKey import RSA\nRSA.generate(1024)", ["rsa-lt-2048"]),
    (
        "pkcs1v15 al cifrar",
        "from cryptography.hazmat.primitives.asymmetric import padding\n"
        "c = pub.encrypt(m, padding.PKCS1v15())",
        ["rsa-pkcs1v15-enc"],
    ),
    (
        "pkcs1v15 al firmar no es hallazgo de cifrado",
        "from cryptography.hazmat.primitives.asymmetric import padding\n"
        "s = key.sign(m, padding.PKCS1v15(), h)",
        [],
    ),
    (
        "curva débil",
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "ec.generate_private_key(ec.SECP192R1())",
        ["ec-weak-curve"],
    ),
    (
        "curva p-256",
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "ec.generate_private_key(ec.SECP256R1())",
        ["ecdh"],
    ),
    (
        "x25519",
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
        "X25519PrivateKey.generate()",
        ["x25519"],
    ),
    (
        "ed25519",
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        "Ed25519PrivateKey.generate()",
        ["eddsa"],
    ),
    (
        "pbkdf2 pocas iteraciones",
        "import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 10000)",
        ["pbkdf2-low-iter"],
    ),
    (
        "pbkdf2 suficiente",
        "import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 600000)",
        ["pbkdf2"],
    ),
    (
        "pbkdf2 pycryptodome por defecto",
        "from Crypto.Protocol.KDF import PBKDF2\nPBKDF2(p, s)",
        ["pbkdf2-low-iter"],
    ),
    ("bcrypt", "import bcrypt\nbcrypt.hashpw(p, bcrypt.gensalt())", ["bcrypt"]),
    (
        "random para un token",
        "import random\ntoken = random.randint(0, 999999)",
        ["insecure-prng-python"],
    ),
    (
        "random en función de contraseñas",
        "import random\ndef new_password():\n    return random.choice('abc')",
        ["insecure-prng-python"],
    ),
    ("random para un juego", "import random\ndado = random.randint(1, 6)", []),
    ("secrets", "import secrets\nsecrets.token_hex(16)", ["csprng"]),
    ("verify=False", "import requests\nrequests.get(u, verify=False)", ["tls-verify-disabled"]),
    ("verify=True", "import requests\nrequests.get(u, verify=True)", []),
    ("verify con ruta", "import requests\nrequests.get(u, verify='/ca.pem')", []),
    ("cert_none", "import ssl\nctx.verify_mode = ssl.CERT_NONE", ["tls-verify-disabled"]),
    ("check_hostname", "ctx.check_hostname = False", ["tls-verify-disabled"]),
    ("check_hostname true", "ctx.check_hostname = True", []),
    ("tls 1.0", "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLSv1)", ["tls1.0"]),
    ("tls 1.1 mínimo", "import ssl\nc.minimum_version = ssl.TLSVersion.TLSv1_1", ["tls1.1"]),
    ("tls 1.3 mínimo", "import ssl\nc.minimum_version = ssl.TLSVersion.TLSv1_3", ["tls1.3"]),
    ("jwt none", "import jwt\njwt.encode(p, None, algorithm='none')", ["jwt-none"]),
    (
        "jwt acepta none",
        "import jwt\njwt.decode(t, k, algorithms=['none', 'RS256'])",
        ["jwt-none", "rsa"],
    ),
    ("jwt es256", "import jwt\njwt.encode(p, k, algorithm='ES256')", ["ecdsa"]),
    (
        "jwt secreto corto",
        "import jwt\njwt.encode(p, 'secreto', algorithm='HS256')",
        ["hmac-sha2", "hmac-short-key"],
    ),
    (
        "jwt secreto largo",
        "import jwt\njwt.encode(p, 'x' * 2 + 'abcdefghijklmnopqrstuvwxyz0123456789', 'HS256')",
        ["hmac-sha2"],
    ),
    (
        "jwt sin verificar firma",
        "import jwt\njwt.decode(t, options={'verify_signature': False})",
        ["jwt-verify-disabled"],
    ),
    (
        "python-jose",
        "from jose import jwt\njwt.encode(p, k, algorithm='none')",
        ["jwt-none"],
    ),
    ("dsa", "from Crypto.PublicKey import DSA\nDSA.generate(2048)", ["dsa"]),
]


@pytest.mark.parametrize(("code", "expected"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_fragmento(scan_source: ScanSource, code: str, expected: list[str]) -> None:
    assert kb_ids(scan_source(code)) == sorted(expected)


def test_linea_y_fragmento(scan_source: ScanSource) -> None:
    result = scan_source("import hashlib\n\n\nx = hashlib.md5(b'x')\n")
    (asset,) = result.assets
    assert asset.location.line == 4
    assert asset.location.snippet == "x = hashlib.md5(b'…')"
    (finding,) = result.findings
    assert finding.classification == ["obsolete"] and finding.severity == "high"
    assert finding.references and all(r.startswith("https://") for r in finding.references)


def test_error_de_sintaxis_no_detiene_el_escaneo(scan_source: ScanSource) -> None:
    result = scan_source("def roto(:\n")
    assert result.assets == [] and len(result.errors) == 1


def test_gravedad_cuantica_segun_uso(scan_source: ScanSource) -> None:
    firma = scan_source("import jwt\njwt.encode(p, k, algorithm='EdDSA')").findings[0]
    kex = scan_source(
        "from cryptography.hazmat.primitives.asymmetric import ec\nk.exchange(ec.ECDH(), p)"
    ).findings[0]
    assert firma.severity == "low" and kex.severity == "medium"


def test_nota_de_agentes_en_jwt(scan_source: ScanSource) -> None:
    finding = scan_source("import jwt\njwt.encode(p, k, algorithm='EdDSA')").findings[0]
    assert "ML-DSA" in finding.rationale and "ML-DSA" in finding.recommendation
