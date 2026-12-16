"""Offline AES data-key rotation on a private copy of an eXamina instance."""
import argparse
import hashlib
import os
import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from flask import Flask
from examina import crypto

VERSION = re.compile(r"v[1-9][0-9]{0,2}")
STORED_NAME = re.compile(r"[0-9a-f]{32}\.pdf")


def rotate_copy(source, destination, new_version, database_name="examina.db"):
    """Never modify source. Activate destination only after this returns."""
    source = Path(source).resolve()
    destination = Path(destination).resolve()
    if not VERSION.fullmatch(new_version):
        raise ValueError("Use a version from v1 through v999.")
    if database_name not in ("examina.db", "test.db"):
        raise ValueError("Unexpected database name.")
    if not (source / database_name).is_file():
        raise ValueError("Source database is missing.")
    if destination.exists() or destination.is_relative_to(source):
        raise ValueError("Destination must be new and outside the source.")
    if any(p.is_symlink() for p in source.rglob("*")):
        raise ValueError("Refusing an instance containing symbolic links.")

    marker = source / "data-key-version"
    old_version = marker.read_text(encoding="ascii").strip() if marker.exists() else "v1"
    if not VERSION.fullmatch(old_version) or int(new_version[1:]) <= int(old_version[1:]):
        raise ValueError("The new key version must be greater than the active version.")
    if (source / "keys" / f"data_{new_version}.key").exists():
        raise ValueError("That data key already exists. Choose another version.")

    # The operator must stop the server and all other database writers first.
    shutil.copytree(source, destination)
    destination.chmod(0o700)
    for p in destination.rglob("*"):
        p.chmod(0o700 if p.is_dir() else 0o600)

    app = Flask("examina_key_rotation")
    app.config.update(KEY_DIR=str(destination / "keys"), DATA_KEY_VERSION=new_version)

    def reencrypt(token, purpose):
        plaintext = crypto.decrypt_bytes(token, purpose)
        result = crypto.encrypt_bytes(plaintext, purpose)
        if not result.startswith(new_version + ":") or crypto.decrypt_bytes(result, purpose) != plaintext:
            raise ValueError("Re-encryption verification failed.")
        return result

    db_path = destination / database_name
    with app.app_context(), closing(sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        crypto._load_key(new_version, create=True)
        with db:
            for row in db.execute("SELECT id, exam_id, content, answer_key FROM questions").fetchall():
                db.execute("UPDATE questions SET content = ?, answer_key = ? WHERE id = ?", (
                    reencrypt(row["content"], f"question:{row['exam_id']}"),
                    reencrypt(row["answer_key"], f"answer:{row['exam_id']}"), row["id"]))
            for row in db.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL").fetchall():
                db.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (
                    reencrypt(row["totp_secret"], f"totp:user:{row['id']}"), row["id"]))
            for row in db.execute("SELECT token_hash, user_id, pending_secret FROM sessions WHERE pending_secret IS NOT NULL").fetchall():
                db.execute("UPDATE sessions SET pending_secret = ? WHERE token_hash = ?", (
                    reencrypt(row["pending_secret"], f"totp:user:{row['user_id']}"), row["token_hash"]))
            for row in db.execute("SELECT * FROM files").fetchall():
                name = row["stored_name"]
                if not STORED_NAME.fullmatch(name):
                    raise ValueError("Unsafe stored file name.")
                path = destination / "uploads" / name
                with path.open("rb") as fh:
                    raw = fh.read(6 * 1024 * 1024 + 1)
                if len(raw) > 6 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != row["sha256"]:
                    raise ValueError(f"File {row['id']} failed integrity verification.")
                if raw.startswith(b"%PDF-"):
                    raise ValueError(f"File {row['id']} is a legacy unencrypted PDF; migrate it first.")
                purpose = f"pdf:{row['kind']}:{row['owner_id']}:{row['exam_id']}:{name}"
                token = reencrypt(raw.decode("ascii"), purpose)
                if len(crypto.decrypt_bytes(token, purpose)) != row["size_bytes"]:
                    raise ValueError("Stored PDF size mismatch.")
                encrypted = token.encode("ascii")
                path.write_bytes(encrypted)
                db.execute("UPDATE files SET sha256 = ? WHERE id = ?", (hashlib.sha256(encrypted).hexdigest(), row["id"]))
            db.execute("INSERT INTO security_log (event, severity, detail) VALUES (?, ?, ?)", (
                "data_key_rotated", "info", f"AES data key rotated from {old_version} to {new_version}"))
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Database integrity check failed.")

    # Only the verified copy loses retired data keys. Never remove signing keys.
    for key in (destination / "keys").glob("data_*.key"):
        if key.name != f"data_{new_version}.key":
            key.unlink()
    marker = destination / "data-key-version"
    marker.write_text(new_version + "\n", encoding="ascii")
    marker.chmod(0o600)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--version", default="v2")
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent / "instance")
    args = parser.parse_args()
    result = rotate_copy(args.source, args.destination, args.version)
    print(f"Rotation verified. New private instance: {result}")
    print("The original instance was not changed.")
