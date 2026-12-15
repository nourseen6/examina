"""eXamina Security Lab: an intentionally vulnerable training range (CTF style).

!!! THE CODE UNDER examina/lab/challenges/ IS VULNERABLE ON PURPOSE !!!
Every seeded flaw is marked "SEEDED-<id> (CWE-...)" so scanners' results can be
checked against a known list (Lecture 5 metrics) and so nobody mistakes it for
the real application.

Safety rules (enforced here, and checked by tests):
- Off by default. Only `python run.py --lab` turns it on. Otherwise /lab is 404.
- Every lab request must come from 127.0.0.1, even if the server were exposed.
- Its own database (instance/lab.db) and its own files (instance/lab/), with
  fictional data only. An attack on the lab can never touch eXamina's data.
- A red banner on every lab page.
- Flags are random per installation, so reading the source does not give them away.

Adding a challenge = adding one file in challenges/ with CHALLENGE and register().
"""
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from ..auth import login_required
from ..security_log import log_event

bp = Blueprint("lab", __name__, url_prefix="/lab")

LAB_SCHEMA = """
CREATE TABLE IF NOT EXISTS lab_flags (slug TEXT PRIMARY KEY, flag TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lab_progress (user_id INTEGER NOT NULL, slug TEXT NOT NULL, solved_at TEXT NOT NULL,
                                         PRIMARY KEY (user_id, slug));
"""


def lab_dir() -> Path:
    return Path(current_app.instance_path) / "lab"


def lab_db() -> sqlite3.Connection:
    if "lab_db" not in g:
        conn = sqlite3.connect(Path(current_app.instance_path) / "lab.db")
        conn.row_factory = sqlite3.Row
        g.lab_db = conn
    return g.lab_db


def _close_lab_db(_exc=None):
    conn = g.pop("lab_db", None)
    if conn is not None:
        conn.close()


def flag_for(slug: str) -> str:
    return lab_db().execute("SELECT flag FROM lab_flags WHERE slug = ?", (slug,)).fetchone()["flag"]


def solved(slug: str) -> bool:
    return bool(lab_db().execute("SELECT 1 FROM lab_progress WHERE user_id = ? AND slug = ?",
                                 (g.user_id, slug)).fetchone())


def all_challenges():
    from .challenges import ALL
    return ALL


def by_slug(slug: str):
    for module in all_challenges():
        if module.CHALLENGE["slug"] == slug:
            return module
    abort(404)


def init_lab(app, reset: bool = False) -> None:
    """Create the lab database and files. Each challenge seeds its own fictional data."""
    db_path = Path(app.instance_path) / "lab.db"
    if reset and db_path.exists():
        db_path.unlink()
    with app.app_context():
        conn = lab_db()
        conn.executescript(LAB_SCHEMA)
        for module in all_challenges():
            slug = module.CHALLENGE["slug"]
            if not conn.execute("SELECT 1 FROM lab_flags WHERE slug = ?", (slug,)).fetchone():
                flag = f"EXAMINA{{{slug.replace('-', '_')}_{secrets.token_hex(6)}}}"
                conn.execute("INSERT INTO lab_flags (slug, flag) VALUES (?, ?)", (slug, flag))
                module.seed(conn, flag, lab_dir())
        conn.commit()
        _close_lab_db()


def init_app(app) -> None:
    """Called only when the lab is switched on (run.py --lab)."""
    if not getattr(bp, "_challenge_routes_added", False):   # a blueprint is set up once per process
        for module in all_challenges():
            module.register(bp)
        bp.teardown_app_request(_close_lab_db)
        bp._challenge_routes_added = True
    app.register_blueprint(bp)
    init_lab(app)


@bp.before_request
def localhost_only():
    if request.remote_addr not in ("127.0.0.1", "::1"):
        abort(404)


@bp.context_processor
def lab_context():
    return {"lab_challenges": [m.CHALLENGE for m in all_challenges()]}


# ---------------------------------------------------------------- the lab's own pages (not vulnerable)

@bp.get("/")
@login_required
def index():
    done = {r["slug"] for r in lab_db().execute("SELECT slug FROM lab_progress WHERE user_id = ?", (g.user_id,))}
    return render_template("lab/index.html", items=[m.CHALLENGE for m in all_challenges()], done=done)


@bp.get("/<slug>/")
@login_required
def challenge(slug):
    module = by_slug(slug)
    return render_template("lab/challenge.html", c=module.CHALLENGE, solved=solved(slug),
                           **module.page_context())


@bp.post("/<slug>/flag")
@login_required
def submit_flag(slug):
    module = by_slug(slug)
    given = (request.form.get("flag") or "")[:100].strip()
    if secrets.compare_digest(given, flag_for(slug)):
        lab_db().execute("INSERT OR IGNORE INTO lab_progress (user_id, slug, solved_at) VALUES (?, ?, ?)",
                         (g.user_id, slug, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")))
        lab_db().commit()
        log_event("lab_solved", "info", f"lab challenge {slug}")
        return redirect(url_for("lab.explain", slug=slug))
    return render_template("lab/challenge.html", c=module.CHALLENGE, solved=solved(slug), wrong_flag=True,
                           **module.page_context()), 400


@bp.get("/<slug>/what-happened")
@login_required
def explain(slug):
    module = by_slug(slug)
    if not solved(slug):
        return redirect(url_for("lab.challenge", slug=slug))
    return render_template("lab/explain.html", c=module.CHALLENGE)
