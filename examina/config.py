"""Application settings.

Secrets never live in this file or in git. The secret key is created once,
the first time the app starts, and is kept in the instance/ folder, which
.gitignore excludes (Lecture 6: key management).
"""
import os
import secrets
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

    return {
        # Lecture 6: secret from a protected file, never hard-coded.
        "SECRET_KEY": os.environ.get("EXAMINA_SECRET_KEY")
        or _load_or_create_secret(instance_path, "secret_key"),
        "DATABASE": str(instance_path / ("test.db" if testing else "examina.db")),
        "LOG_FILE": str(instance_path / "logs" / "app.log"),
        "CERT_DIR": str(instance_path / "certs"),
        # Lecture 9: refuse any request body larger than 5 MB.
        "MAX_CONTENT_LENGTH": 5 * 1024 * 1024,
        # Lecture 1 secure defaults: never show debug pages to users.
        "DEBUG": False,
        "PROPAGATE_EXCEPTIONS": False,
        "TESTING": testing,
        # Lecture 6: session cookies (fully used from Step 2).
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
    }
