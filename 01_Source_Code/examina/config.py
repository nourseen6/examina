"""Application settings.

Secrets never live in this file or in git. The secret key is created once,
the first time the app starts, and is kept in the instance/ folder, which
.gitignore excludes (Lecture 6: key management).
"""
import os
import secrets
import re
from pathlib import Path


def _load_or_create_secret(instance_path: Path, name: str) -> str:
    """Read a secret from instance/<name>, or create it with a CSPRNG."""
    path = instance_path / name
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    value = secrets.token_hex(32)
    # O_EXCL: fail instead of overwriting if another process created it first.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(value)
    return value


def build_config(instance_path: Path, testing: bool = False) -> dict:
    instance_path.mkdir(parents=True, exist_ok=True)
    (instance_path / "logs").mkdir(exist_ok=True)

    version_file = instance_path / "data-key-version"

    data_key_version = (
        version_file.read_text(encoding="ascii").strip()
        if version_file.exists()
        else "v1"
    )

    if not re.fullmatch(r"v[1-9][0-9]{0,2}", data_key_version):
        raise ValueError("Invalid data key version.")
    return {
        # Lecture 6: secret from a protected file, never hard-coded.
        "SECRET_KEY": os.environ.get("EXAMINA_SECRET_KEY")
        or _load_or_create_secret(instance_path, "secret_key"),
        "DATABASE": str(instance_path / ("test.db" if testing else "examina.db")),
        "LOG_FILE": str(instance_path / "logs" / "app.log"),
        "CERT_DIR": str(instance_path / "certs"),
        # Lecture 9: refuse any request body larger than 5 MB.
        "MAX_CONTENT_LENGTH": 5 * 1024 * 1024,
        # Lecture 7: uploads live outside the web folder, under random names.
        # One PDF is at most 4 MB, so it always fits inside the 5 MB request limit.
        "UPLOAD_DIR": str(instance_path / "uploads"),
        "MAX_UPLOAD_BYTES": 4 * 1024 * 1024,
        # Lecture 1 secure defaults: never show debug pages to users.
        "DEBUG": False,
        "PROPAGATE_EXCEPTIONS": False,
        "TESTING": testing,
        # Lecture 6: session cookies. Flask's own cookie gets the same flags,
        # even though eXamina keeps the real session on the server (auth.py).
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        # __Host- prefix: the browser accepts this cookie only over HTTPS, for this
        # exact host and path "/", so a subdomain cannot plant or overwrite it.
        "AUTH_COOKIE_NAME": "__Host-examina_session",
        "SESSION_IDLE_MINUTES": 30,        # signed out after 30 minutes without activity
        "SESSION_MAX_HOURS": 8,            # and after 8 hours in any case
        "MFA_PENDING_MINUTES": 5,          # time allowed to type the 2FA code
        # Lecture 6: brute force. Lockout per account, rate limit per IP.
        "LOCKOUT_THRESHOLD": 5,
        "LOCKOUT_MINUTES": 15,
        "LOGIN_RATE_LIMIT": "10 per minute",
        "SIGNUP_RATE_LIMIT": "5 per minute",
        "API_RATE_LIMIT": "60 per minute",          # autosave: about one save a second at most
        "RATELIMIT_STORAGE_URI": "memory://",
        # Lecture 6: bcrypt work factor. 12 = about 0.25 s per guess for an attacker.
        # Tests use 4 only to run fast; a test checks the real app uses 12.
        "BCRYPT_ROUNDS": 4 if testing else 12,
        # Lecture 6: key management. Data keys live here, never in code or git.
        "KEY_DIR": str(instance_path / "keys"),
        "DATA_KEY_VERSION": data_key_version,
    }
