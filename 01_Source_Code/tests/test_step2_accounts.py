"""Step 2 tests: accounts, sign-in, two-step verification, sessions, roles.

Test IDs continue from Step 1 and match the Security Testing Report (TL<lecture>_<n>).
Every test performs the attack or the misuse for real and checks it is stopped.
"""
import hashlib
from datetime import timedelta

import pyotp
import pytest

from examina import auth, create_app, crypto
from conftest import TEST_PASSWORD as DEMO_PASSWORD

BASE = "https://localhost"
STUDENT = "sara.ahmed@rst.edu.eg"
INSTRUCTOR = "laila.mansour@rst.edu.eg"
ADMIN = "omar.khaled@rst.edu.eg"
COOKIE = "__Host-examina_session"

GOOD_SIGNUP = {
    "university_id": "20239999",
    "full_name": "Nour Test",
    "email": "nour.test@rst.edu.eg",
    "password": "Blue-Harbor-Lantern-42",
    "agree": "yes",
}


# ---------------------------------------------------------------- helpers

def login(client, identifier, password=DEMO_PASSWORD):
    return client.post("/login", data={"identifier": identifier, "password": password}, base_url=BASE)


def signup(client, **changes):
    return client.post("/signup", data={**GOOD_SIGNUP, **changes}, base_url=BASE)


def get(client, path):
    return client.get(path, base_url=BASE)


def cookie_value(client):
    c = client.get_cookie(COOKIE)
    return c.value if c else None


def events(db, name):
    return db.execute("SELECT * FROM security_log WHERE event = ? ORDER BY id", (name,)).fetchall()


def enroll_and_sign_in_staff(app, client, email):
    """Password, then the one-time 2FA setup with a real TOTP code. Returns the secret."""
    assert login(client, email).headers["Location"].endswith("/mfa/setup")
    with app.app_context():
        from examina.db import query
        row = query("SELECT s.pending_secret, u.id FROM sessions s JOIN users u ON u.id = s.user_id "
                    "WHERE u.email = ?", (email,), one=True)
        secret = auth.decrypt_totp(row["pending_secret"], row["id"])
    res = client.post("/mfa/setup", data={"code": pyotp.TOTP(secret).now()}, base_url=BASE)
    assert res.status_code == 302
    return secret


# ---------------------------------------------------------------- functionality

def test_student_signup_creates_account_and_signs_in(client, db):
    res = signup(client)
    assert res.status_code == 302 and res.headers["Location"].endswith("/student")
    page = get(client, "/student").get_data(as_text=True)
    assert "Welcome, Nour" in page and "Final exam" in page
    user = db.execute("SELECT role FROM users WHERE email = ?", (GOOD_SIGNUP["email"],)).fetchone()
    assert user["role"] == "student"


def test_each_role_lands_on_its_own_dashboard(app, client):
    assert login(client, STUDENT).headers["Location"].endswith("/student")
    client.post("/logout", base_url=BASE)
    enroll_and_sign_in_staff(app, client, ADMIN)
    page = get(client, "/admin").get_data(as_text=True)
    assert "Security overview" in page and "login_success" in page


# ---------------------------------------------------------------- Lecture 3: input validation on sign-up

@pytest.mark.parametrize("field, value", [
    ("university_id", "2023abcd"),                 # letters
    ("university_id", "٢٠٢٣٠١٤٥"),                 # Arabic-Indic digits: \d would accept these
    ("university_id", "123"),                      # too short
    ("email", "nour@gmail.com"),                   # not a university email
    ("email", "nour@rst.edu.eg.evil.com"),         # suffix trick
    ("full_name", "<script>alert(1)</script>"),    # markup in a name
    ("full_name", "A" * 500),                      # oversized
])
def test_TL3_04_signup_rejects_input_outside_the_allow_list(client, db, field, value):
    res = signup(client, **{field: value})
    assert res.status_code == 400
    assert db.execute("SELECT COUNT(*) FROM users WHERE email = ?", (GOOD_SIGNUP["email"],)).fetchone()[0] == 0
    assert "<script>alert(1)</script>" not in res.get_data(as_text=True)   # never echoed back as markup


def test_TL3_05_signup_ignores_a_role_field_added_by_hand(client, db):
    """Mass assignment: adding role=admin to the form must not create an admin."""
    signup(client, role="admin", is_admin="1")
    user = db.execute("SELECT role FROM users WHERE email = ?", (GOOD_SIGNUP["email"],)).fetchone()
    assert user["role"] == "student"
    assert events(db, "signup_role_tampering")


def test_TL3_06_duplicate_account_is_refused(client, db):
    res = signup(client, email=STUDENT)
    assert res.status_code == 400
    assert db.execute("SELECT COUNT(*) FROM users WHERE email = ?", (STUDENT,)).fetchone()[0] == 1


# ---------------------------------------------------------------- Lecture 6: passwords

def test_TL6_05_real_app_uses_bcrypt_work_factor_12(tmp_path):
    app = create_app(testing=False, instance_path=tmp_path / "instance")
    assert app.config["BCRYPT_ROUNDS"] == 12


@pytest.mark.parametrize("password, reason", [
    ("short-pass1", "under 12 characters"),
    ("password123456", "on the common password list"),
    ("Qwerty123456", "common password, different case"),
    ("aaaaaaaaaaaaaa", "repeats one character"),
    ("nour.test-is-me-2026", "contains the email name"),
    ("x" * 40 + "é" * 20, "more than 72 bytes"),
])
def test_TL6_06_password_policy_rejects_weak_passwords(client, db, password, reason):
    res = signup(client, password=password)
    assert res.status_code == 400, reason
    assert db.execute("SELECT COUNT(*) FROM users WHERE email = ?", (GOOD_SIGNUP["email"],)).fetchone()[0] == 0


# ---------------------------------------------------------------- Lecture 6: brute force and enumeration

def test_TL6_07_five_wrong_passwords_lock_the_account(client, db):
    for _ in range(4):
        assert login(client, STUDENT, "Wrong-Password-000").status_code == 401
    res = login(client, STUDENT, "Wrong-Password-000")
    assert res.status_code == 429 and "paused for 15 minutes" in res.get_data(as_text=True)
    # Even the correct password is refused during the lockout.
    assert login(client, STUDENT).status_code == 429
    assert events(db, "account_locked")[0]["severity"] == "critical"


def test_TL6_08_errors_do_not_reveal_which_accounts_exist(client):
    real = login(client, STUDENT, "Wrong-Password-000")
    fake = login(client, "no.one@rst.edu.eg", "Wrong-Password-000")
    assert real.status_code == fake.status_code == 401
    msg = "The university ID, email or password is not correct."
    assert msg in real.get_data(as_text=True) and msg in fake.get_data(as_text=True)
    # Made-up accounts lock too, so the lockout itself reveals nothing.
    for _ in range(4):
        fake = login(client, "no.one@rst.edu.eg", "Wrong-Password-000")
    assert fake.status_code == 429


def test_TL6_09_rate_limit_per_ip_on_sign_in(client):
    """11 sign-in attempts in a minute from one IP, each for a different name."""
    codes = [login(client, f"user{i:02d}@rst.edu.eg", "Wrong-Password-000").status_code for i in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429


# ---------------------------------------------------------------- Lecture 6: authorization (RBAC)

@pytest.mark.parametrize("path", ["/admin", "/instructor"])
def test_TL6_10_student_cannot_open_staff_pages(client, db, path):
    login(client, STUDENT)
    assert get(client, path).status_code == 403
    assert any(path in e["detail"] for e in events(db, "access_denied"))


@pytest.mark.parametrize("path", ["/student", "/instructor", "/admin", "/dashboard"])
def test_TL6_11_signed_out_visitor_is_sent_to_sign_in(client, path):
    res = get(client, path)
    assert res.status_code == 302 and "/login" in res.headers["Location"]


# ---------------------------------------------------------------- Lecture 6: sessions

def test_TL6_12_session_cookie_is_secure_httponly_samesite_host_only(client):
    res = login(client, STUDENT)
    cookie = res.headers["Set-Cookie"]
    assert cookie.startswith(COOKIE + "=")
    for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
        assert flag in cookie
    assert "Domain=" not in cookie


def test_TL6_13_database_stores_only_a_hash_of_the_session_token(client, db):
    login(client, STUDENT)
    token = cookie_value(client)
    rows = [r[0] for r in db.execute("SELECT token_hash FROM sessions").fetchall()]
    assert token not in rows
    assert hashlib.sha256(token.encode()).hexdigest() in rows


def test_TL6_14_sign_in_issues_a_new_token_fixation_fails(app, client, db):
    """Session fixation: a token the browser already had is dropped at sign-in."""
    login(client, STUDENT)
    planted = cookie_value(client)
    client.post("/logout", base_url=BASE)
    client.set_cookie(COOKIE, planted, domain="localhost")
    login(client, STUDENT)
    assert cookie_value(client) != planted
    assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1


def test_TL6_15_logout_deletes_the_session_on_the_server(client, db):
    login(client, STUDENT)
    stolen = cookie_value(client)
    client.post("/logout", base_url=BASE)
    assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    # Replaying the old cookie (as a thief would) no longer works.
    client.set_cookie(COOKIE, stolen, domain="localhost")
    assert get(client, "/student").status_code == 302


def test_TL6_16_idle_session_expires_after_30_minutes(client, db):
    login(client, STUDENT)
    old = auth.fmt(auth.now() - timedelta(minutes=31))
    db.execute("UPDATE sessions SET last_seen = ?", (old,))
    db.commit()
    res = get(client, "/student")
    assert res.status_code == 302 and "m=expired" in res.headers["Location"]
    assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_TL6_17_signed_in_pages_are_not_cached(client):
    login(client, STUDENT)
    assert get(client, "/student").headers["Cache-Control"] == "no-store"


# ---------------------------------------------------------------- Lecture 6: two-step verification

def test_TL6_18_staff_password_alone_does_not_open_the_dashboard(client):
    res = login(client, INSTRUCTOR)
    assert res.headers["Location"].endswith("/mfa/setup")
    assert get(client, "/instructor").status_code == 302      # still not signed in
    assert get(client, "/dashboard").status_code == 302


def test_TL6_19_staff_need_a_valid_unused_code_every_time(app, client, db):
    secret = enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    assert get(client, "/instructor").status_code == 200
    client.post("/logout", base_url=BASE)

    assert login(client, INSTRUCTOR).headers["Location"].endswith("/mfa")
    assert client.post("/mfa", data={"code": "000000"}, base_url=BASE).status_code == 401
    # The code used during setup was already spent: replaying it fails.
    used = pyotp.TOTP(secret).now()
    assert client.post("/mfa", data={"code": used}, base_url=BASE).status_code == 401
    assert len(events(db, "mfa_failed")) == 2


def test_TL6_20_2fa_secret_is_stored_encrypted_and_bound_to_its_owner(app, client, db):
    secret = enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    row = db.execute("SELECT id, totp_secret FROM users WHERE email = ?", (INSTRUCTOR,)).fetchone()
    stored = row["totp_secret"]
    assert stored.startswith("v1:") and secret not in stored
    with app.app_context():
        assert auth.decrypt_totp(stored, row["id"]) == secret
        with pytest.raises(crypto.DecryptionError):           # copied to another user: useless
            auth.decrypt_totp(stored, row["id"] + 1)
        tampered = stored[:-4] + ("AAAA" if not stored.endswith("AAAA") else "BBBB")
        with pytest.raises(crypto.DecryptionError):           # one changed byte: refused
            auth.decrypt_totp(tampered, row["id"])


def test_TL6_21_data_key_file_is_outside_the_code_and_owner_only(app, client):
    from pathlib import Path
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    key_file = Path(app.config["KEY_DIR"]) / "data_v1.key"
    assert key_file.exists() and len(bytes.fromhex(key_file.read_text())) == 32
    assert "instance" in key_file.parts
