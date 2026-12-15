"""Database access.

Rules used everywhere in eXamina:
- Every query uses ? placeholders. User data is never glued into SQL text
  (Lecture 8: SQL injection).
- One connection per request, always closed at the end of the request, even
  after an error (Lecture 9: release resources).
- A busy timeout, so a locked database fails safely instead of hanging (Lecture 9).
"""
import sqlite3
from pathlib import Path

import click
from flask import Flask, current_app, g

SCHEMA_FILE = Path(__file__).resolve().parents[2] / "02_Database" / "schema.sql"


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"], timeout=5,
                               detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def get_ro_db() -> sqlite3.Connection:
    """Lecture 7: least privilege. Report pages only read, so they get a connection
    that SQLite itself refuses to write with (mode=ro). A bug or an injection in a
    report cannot change data."""
    if "ro_db" not in g:
        uri = Path(current_app.config["DATABASE"]).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        g.ro_db = conn
    return g.ro_db


def query_ro(sql: str, params: tuple = (), one: bool = False):
    rows = get_ro_db().execute(sql, params).fetchall()
    return (rows[0] if rows else None) if one else rows


def close_db(_exc=None) -> None:
    for name in ("db", "ro_db"):
        conn = g.pop(name, None)
        if conn is not None:
            conn.close()


def query(sql: str, params: tuple = (), one: bool = False):
    rows = get_db().execute(sql, params).fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql: str, params: tuple = ()) -> int:
    conn = get_db()
    cur = conn.execute(sql, params)
    conn.commit()
    return cur.lastrowid


def init_db() -> None:
    conn = get_db()
    conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    conn.commit()


def init_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)

    @app.cli.command("init-db")
    def init_db_command():
        """Create (or reset) all tables."""
        init_db()
        click.echo("Database created.")

    @app.cli.command("seed")
    def seed_command():
        """Reset the database and load the fictional demo data."""
        from .seed import DEMO_PASSWORD_FILE, demo_password, seed
        init_db()
        seed(demo_password(app.instance_path))
        click.echo(f"Database reset and filled with fictional demo data. Password: instance/{DEMO_PASSWORD_FILE}")
