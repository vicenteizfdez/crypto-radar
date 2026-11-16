"""Autenticación de ejemplo con fallos deliberados."""

import hashlib
import hmac
import random
import secrets
import string

import jwt

PBKDF2_ITERATIONS = 1000


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def cache_key(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def derive_key(password: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, PBKDF2_ITERATIONS)


def derive_key_ok(password: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)


def reset_token() -> str:
    return "".join(random.choice(string.ascii_letters) for _ in range(8))


def shuffle_cards(cards: list[int]) -> int:
    return random.choice(cards)


def session_id() -> str:
    return secrets.token_urlsafe(32)


def sign_message(message: bytes, key: bytes) -> str:
    return hmac.new(key, message, hashlib.sha1).hexdigest()


def issue_token(payload: dict) -> str:
    return jwt.encode(payload, "demo", algorithm="HS256")


def issue_agent_grant(payload: dict, private_key: str) -> str:
    return jwt.encode(payload, private_key, algorithm="EdDSA")


def read_token(token: str) -> dict:
    return jwt.decode(token, "demo", algorithms=["none", "HS256"])


def read_token_unverified(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})
