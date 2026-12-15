"""Password policy and storage (Lecture 6).

Storage: bcrypt. It is slow on purpose (work factor 12, about 0.25 s per try),
and every hash has its own random salt inside it, so two people with the same
password get different hashes and precomputed rainbow tables are useless.
Fast hashes such as MD5 or SHA-256 let an attacker try billions per second.

Policy: at least 12 characters, at most 72 bytes, not a known common password,
and not built from the user's own name, email or ID.
bcrypt reads only the first 72 bytes of a password, so longer input is refused
instead of being silently cut (Lecture 4: know your buffer sizes).
"""
from functools import lru_cache
from pathlib import Path

import bcrypt
from flask import current_app

from .validation import ValidationError

MIN_LENGTH = 12
MAX_BYTES = 72
COMMON_FILE = Path(__file__).resolve().parent / "data" / "common_passwords.txt"


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset:
    words = COMMON_FILE.read_text(encoding="utf-8").split()
    return frozenset(w.strip().lower() for w in words if w.strip() and not w.startswith("#"))


def check_policy(password, *, name: str = "", email: str = "", university_id: str = "") -> str:
    if not isinstance(password, str) or not password:
        raise ValidationError("Choose a password.")
    if len(password) < MIN_LENGTH:
        raise ValidationError(f"Password must be at least {MIN_LENGTH} characters.")
    if len(password.encode("utf-8")) > MAX_BYTES:
        raise ValidationError("Password is too long (72 bytes at most).")
    lowered = password.lower()
    if lowered in _common_passwords():
        raise ValidationError("This password is on the list of common passwords. Choose another one.")
    if len(set(lowered)) <= 3:
        raise ValidationError("This password repeats the same few characters. Choose another one.")
    personal = [university_id, email.split("@")[0]] + name.lower().split()
    for part in personal:
        if part and len(part) >= 4 and part.lower() in lowered:
            raise ValidationError("Password must not contain your name, email or university ID.")
    return password


def hash_password(password: str) -> str:
    rounds = current_app.config["BCRYPT_ROUNDS"]
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


@lru_cache(maxsize=4)
def _dummy_hash(rounds: int) -> bytes:
    return bcrypt.hashpw(b"examina-dummy-password", bcrypt.gensalt(rounds=rounds))


def verify_password(password, stored_hash: str | None) -> bool:
    """Constant work whether or not the account exists.

    When there is no account, we still run bcrypt on a dummy hash, so the
    response time does not reveal which emails are registered.
    """
    candidate = password.encode("utf-8") if isinstance(password, str) else b""
    too_long = len(candidate) > MAX_BYTES
    if too_long:
        candidate = candidate[:MAX_BYTES]
    target = stored_hash.encode("ascii") if stored_hash else _dummy_hash(current_app.config["BCRYPT_ROUNDS"])
    try:
        ok = bcrypt.checkpw(candidate, target)
    except ValueError:
        return False
    return ok and bool(stored_hash) and not too_long
