"""Step 1 tests: base app, database, errors, logging, HTTPS.

Test IDs match the Security Testing Report (TL<lecture>-<n>).
"""
import re
import sqlite3
from pathlib import Path

import pytest
from cryptography import x509

from examina.certs import ensure_local_cert


def test_landing_page_shows_live_numbers(client):
    """Functionality: the public page renders with counts read from the database."""
    res = client.get("/")
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert "eXamina" in html
    assert "3 exams on the platform" in html
    assert "4 students enrolled" in html


# ---------- Lecture 3: secure exception handling ----------

def test_TL3_01_crash_shows_safe_page_only(client):
    """An unexpected bug shows a generic page with a reference, never internals."""
    res = client.get("/_test/crash")
    html = res.get_data(as_text=True)
    assert res.status_code == 500
    assert re.search(r"Reference: [0-9A-F]{6}", html)
    for leak in ("Traceback", "ZeroDivisionError", "division by zero", ".py", "sqlite"):
        assert leak not in html, f"error page leaked {leak!r}"


def test_TL3_02_crash_details_go_to_server_log_with_same_ref(app, client, db):
    """The full error is kept on the server, findable by the reference shown to the user."""
    html = client.get("/_test/crash").get_data(as_text=True)
    ref = re.search(r"Reference: ([0-9A-F]{6})", html).group(1)
    log_text = Path(app.config["LOG_FILE"]).read_text(encoding="utf-8")
    assert f"ref={ref}" in log_text and "ZeroDivisionError" in log_text
    row = db.execute("SELECT severity, detail FROM security_log WHERE event = 'server_error'").fetchone()
    assert row["severity"] == "critical" and ref in row["detail"]


def test_TL3_03_unknown_page_is_a_clean_404(client):
    res = client.get("/admin/../../etc/passwd")
    assert res.status_code == 404
    assert "Page not found" in res.get_data(as_text=True)


# ---------- Lecture 3 / 4: database is a second wall (defense in depth) ----------

@pytest.mark.parametrize("sql, params", [
    ("UPDATE exams SET duration_min = ? WHERE id = 1", (99999,)),          # range
    ("UPDATE exams SET duration_min = ? WHERE id = 1", (-5,)),             # negative
    ("UPDATE users SET role = ? WHERE id = 1", ("superadmin",)),           # allow list
    ("UPDATE questions SET marks = ? WHERE id = 1", (101,)),               # bounds
    ("UPDATE questions SET answer_key = ? WHERE id = 1", ("2",)),          # must stay encrypted
    ("UPDATE users SET university_id = ? WHERE id = 4", ("2023abcd",)),    # format
    ("UPDATE users SET email = ? WHERE id = 4", ("x@gmail.com",)),         # domain
])
def test_TL4_01_database_rejects_out_of_range_values(db, sql, params):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(sql, params)


# ---------- Lecture 6: passwords and secrets ----------

def test_TL6_01_passwords_are_bcrypt_with_unique_salts(app, db):
    # The work factor follows the config: 12 in the real app (checked in TL6_05), 4 in tests for speed.
    prefix = f"$2b${app.config['BCRYPT_ROUNDS']:02d}$"
    hashes = [r["password_hash"] for r in db.execute("SELECT password_hash FROM users")]
    assert all(h.startswith(prefix) for h in hashes)
    assert len(set(hashes)) == len(hashes), "same password must give different hashes"


def test_TL6_02_secret_key_is_random_and_kept_in_instance_folder(app):
    path = Path(app.instance_path) / "secret_key"
    assert path.exists()
    assert re.fullmatch(r"[0-9a-f]{64}", app.config["SECRET_KEY"])


def test_TL6_03_local_https_certificate_is_valid_for_localhost(tmp_path):
    cert_path, key_path = ensure_local_cert(str(tmp_path / "certs"))
    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in names.get_values_for_type(x509.DNSName)
    assert Path(key_path).read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


def test_TL6_04_session_cookie_flags_are_secure_by_default(app):
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["DEBUG"] is False


# ---------- Lecture 9: resource limits and logging ----------

def test_TL9_01_oversized_request_is_refused(client, db):
    res = client.post("/_test/echo", data=b"x" * (6 * 1024 * 1024))
    assert res.status_code == 413
    assert db.execute("SELECT COUNT(*) FROM security_log WHERE event = 'http_413'").fetchone()[0] == 1


def test_TL9_02_security_log_is_append_only(db):
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("UPDATE security_log SET detail = 'hidden' WHERE id = 1")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM security_log")
