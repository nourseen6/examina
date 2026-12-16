"""Encryption of sensitive fields with AES-256-GCM (Lecture 6).

Why AES-GCM: one key both encrypts and checks integrity. If anyone changes a
single byte of the stored value, decryption fails instead of returning
garbage (authenticated encryption).

Key management:
- Keys are random 32-byte values kept in instance/keys/, outside the code and
  outside git. They are created on first use, readable only by the owner (0600).
- Every stored value starts with its key version ("v1:..."). To rotate, create
  v2, switch DATA_KEY_VERSION, and re-encrypt: old values still name the key
  that can open them (the procedure is in the Step 2 explainer).
- "Associated data" ties a value to its purpose and owner, e.g. "totp:user:4".
  A secret copied from one user's row to another user's row will not decrypt.

Used in Step 2 for the staff 2FA secrets, and in Step 5 for exam questions.
"""
import base64
import hashlib
import hmac
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

NONCE_BYTES = 12           # 96-bit nonce: the size GCM is designed for
VERSION_RE = re.compile(r"^v([0-9]{1,3})$")


class DecryptionError(Exception):
    """Wrong key, wrong owner, or the stored value was changed."""


def _key_path(version: str, kind: str = "data") -> Path:
    if not VERSION_RE.match(version) or kind not in ("data", "sign"):
        raise ValueError("bad key version")
    return Path(current_app.config["KEY_DIR"]) / f"{kind}_{version}.key"


def _load_key(version: str, create: bool = False, kind: str = "data") -> bytes:
    path = _key_path(version, kind)
    if path.exists():
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    elif create:
        path.parent.mkdir(parents=True, exist_ok=True)
        key = AESGCM.generate_key(bit_length=256)
        # O_EXCL: never overwrite a key that already exists (that would lose data).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(key.hex())
    else:
        raise DecryptionError("unknown key version")
    if len(key) != 32:
        raise DecryptionError("key file is damaged")
    return key


def encrypt_bytes(plaintext: bytes, purpose: str) -> str:
    version = current_app.config["DATA_KEY_VERSION"]
    key = _load_key(version, create=True)
    nonce = os.urandom(NONCE_BYTES)

    ciphertext = AESGCM(key).encrypt(
        nonce, plaintext, purpose.encode("utf-8")
    )

    return f"{version}:" + base64.urlsafe_b64encode(
        nonce + ciphertext
    ).decode("ascii")


def decrypt_bytes(token: str, purpose: str) -> bytes:
    try:
        version, payload = token.split(":", 1)
        raw = base64.urlsafe_b64decode(payload.encode("ascii"))
        key = _load_key(version)

        nonce = raw[:NONCE_BYTES]
        ciphertext = raw[NONCE_BYTES:]

        return AESGCM(key).decrypt(
            nonce, ciphertext, purpose.encode("utf-8")
        )

    except DecryptionError:
        raise
    except Exception as exc:
        raise DecryptionError(
            "value could not be decrypted"
        ) from exc


def encrypt(plaintext: str, purpose: str) -> str:
    return encrypt_bytes(plaintext.encode("utf-8"), purpose)


def decrypt(token: str, purpose: str) -> str:
    return decrypt_bytes(token, purpose).decode("utf-8")


# ---------------------------------------------------------------- signatures (HMAC-SHA256)
# A separate key from the encryption key: one key, one job. If one leaks, the
# other still protects its own data (Lecture 6: key separation).

def sign(message: str, purpose: str) -> str:
    key = _load_key("v1", create=True, kind="sign")
    data = f"{purpose}\n{message}".encode("utf-8")
    return "v1:" + hmac.new(key, data, hashlib.sha256).hexdigest()


def verify_signature(message: str, purpose: str, signature: str) -> bool:
    try:
        expected = sign(message, purpose)
    except Exception:
        return False
    # compare_digest takes the same time whether the first or the last byte differs,
    # so an attacker cannot guess a valid signature byte by byte from response times.
    return hmac.compare_digest(expected, signature or "")
