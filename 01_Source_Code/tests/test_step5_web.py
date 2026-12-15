"""Step 5 tests: CSRF, security headers, CSP, no third-party content, banner,
encrypted questions, JSON size limit (Lectures 6, 8, 9)."""
import re
from pathlib import Path

import pytest

from examina import crypto, exams
from test_step2_accounts import BASE, INSTRUCTOR, STUDENT, enroll_and_sign_in_staff, events, get, login

APP_DIR = Path(__file__).resolve().parents[1] / "examina"


def exam_id(db, title):
    return db.execute("SELECT id FROM exams WHERE title = ?", (title,)).fetchone()["id"]


# ---------------------------------------------------------------- CSRF

@pytest.mark.parametrize("path, data", [
    ("/login", {"identifier": STUDENT, "password": "x"}),
    ("/signup", {"university_id": "20231111"}),
    ("/logout", {}),
])
def test_TL8_05_post_without_csrf_token_is_refused(client, db, path, data):
    login(client, STUDENT)
    res = client.post(path, data=data, base_url=BASE, csrf=False)          # what a forged form would send
    assert res.status_code == 400
    assert events(db, "csrf_rejected")


def test_TL8_06_forged_state_change_does_nothing(app, client, db):
    """A page on another site submits 'publish' and 'delete' forms with the instructor's cookie."""
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    draft = exam_id(db, "Midterm practice")
    assert client.post(f"/instructor/exams/{draft}/publish", base_url=BASE, csrf=False).status_code == 400
    assert client.post(f"/instructor/exams/{draft}/delete", base_url=BASE, csrf=False,
                       data={"csrf_token": "0" * 64}).status_code == 400
    assert db.execute("SELECT status FROM exams WHERE id = ?", (draft,)).fetchone()["status"] == "draft"


def test_TL8_07_answers_api_needs_the_csrf_header(client, db):
    lab = exam_id(db, "Lab test")
    login(client, STUDENT)
    client.post(f"/exams/{lab}/start", base_url=BASE)
    qid = db.execute("SELECT id FROM questions WHERE exam_id = ? LIMIT 1", (lab,)).fetchone()["id"]
    res = client.post(f"/api/exams/{lab}/answers", json={"question_id": qid, "option": 1}, base_url=BASE, csrf=False)
    assert res.status_code == 400
    assert not db.execute("SELECT 1 FROM answers a JOIN attempts t ON t.id = a.attempt_id WHERE t.exam_id = ?", (lab,)).fetchone()


def test_TL8_08_token_from_before_sign_in_is_useless_after(client):
    page = get(client, "/login").get_data(as_text=True)
    anon_token = re.search(r'name="csrf-token" content="([0-9a-f]{64})"', page).group(1)
    login(client, STUDENT)
    res = client.post("/logout", data={"csrf_token": anon_token}, base_url=BASE, csrf=False)
    assert res.status_code == 400                                          # bound to the session


def test_TL8_09_csrf_cookie_flags(client):
    res = get(client, "/login")
    cookie = [h for h in res.headers.getlist("Set-Cookie") if h.startswith("__Host-examina_csrf=")][0]
    for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
        assert flag in cookie
    assert "Domain" not in cookie


# ---------------------------------------------------------------- headers and CSP

@pytest.mark.parametrize("path", ["/", "/login", "/does-not-exist"])
def test_TL8_10_security_headers_on_every_response(client, path):
    h = get(client, path).headers
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert "camera=()" in h["Permissions-Policy"]
    assert h["Cross-Origin-Embedder-Policy"] == "require-corp"
    csp = h["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_TL8_10b_hsts_on_the_real_domain_not_on_localhost(client):
    assert client.get("/", base_url="https://exam.rst.edu.eg").headers["Strict-Transport-Security"].startswith("max-age=31536000")
    # On localhost the certificate is self-signed: HSTS would lock the browser out of the demo.
    assert "Strict-Transport-Security" not in client.get("/", base_url=BASE).headers


def test_TL8_11_pages_have_no_inline_script_or_style(app, client, db):
    """The CSP forbids inline code, so the pages must not need any."""
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    pages = ["/", "/login", "/instructor", f"/instructor/exams/{exam_id(db, 'Midterm practice')}"]
    for path in pages:
        html = get(client, path).get_data(as_text=True)
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), path
        assert not re.search(r"\sstyle=", html), path
        assert not re.search(r"\son[a-z]+=", html, re.I), path


def test_TL8_12_no_third_party_resources(tmp_path):
    """Fonts and photos are served by eXamina itself (CSP 'self', no tracking, works offline)."""
    for f in list((APP_DIR / "templates").rglob("*.html")) + list((APP_DIR / "static").rglob("*.css")) \
            + list((APP_DIR / "static").rglob("*.js")):
        urls = [u for u in re.findall(r"https?://[^\s\"')]+", f.read_text(encoding="utf-8")) if "w3.org" not in u]
        assert not urls, f"{f.name}: {urls}"


def test_fonts_and_photos_are_local_and_the_stylesheet_is_intact():
    """Regression: a broken @import line once swallowed the :root block (all colours and fonts)."""
    css = (APP_DIR / "static" / "css" / "examina.css").read_text(encoding="utf-8")
    assert css.count("@import") == 1 and "@import url('fonts.css');" in css and "family=" not in css
    assert ":root {" in css and "--sans:" in css
    fonts = (APP_DIR / "static" / "css" / "fonts.css").read_text(encoding="utf-8")
    for name in ("Cinzel", "Inter", "JetBrains Mono"):
        assert f"font-family: '{name}'" in fonts
    for f in (APP_DIR / "static" / "fonts").glob("*.woff2"):
        assert f.read_bytes()[:4] == b"wOF2"


def test_TL8_13_server_does_not_advertise_its_version():
    import run
    assert run.QuietRequestHandler.version_string(None) == "eXamina"


# ---------------------------------------------------------------- encryption at rest

def test_TL6_32_questions_and_answers_are_encrypted_in_the_database(app, db):
    rows = db.execute("SELECT * FROM questions").fetchall()
    dump = " ".join(str(dict(r)) for r in rows)
    assert "Which defense stops SQL injection" not in dump and "Parameterized queries" not in dump
    assert all(r["content"].startswith("v1:") and r["answer_key"].startswith("v1:") for r in rows)
    eid = rows[0]["exam_id"]
    with app.app_context():
        assert exams.questions(eid)[0]["body"]                              # the app can read them


def test_TL6_33_encrypted_question_cannot_be_moved_to_another_exam(app, db):
    final, quiz = exam_id(db, "Final exam"), exam_id(db, "Quiz 2")
    stolen = db.execute("SELECT content FROM questions WHERE exam_id = ? LIMIT 1", (final,)).fetchone()["content"]
    with app.app_context():
        with pytest.raises(crypto.DecryptionError):
            crypto.decrypt(stolen, f"question:{quiz}")


def test_TL6_34_room_never_decrypts_the_answer_key(app, db, monkeypatch):
    decrypted = []
    real = crypto.decrypt
    monkeypatch.setattr(crypto, "decrypt", lambda token, purpose: decrypted.append(purpose) or real(token, purpose))
    with app.app_context():
        exams.questions(exam_id(db, "Lab test"))
    assert decrypted and not any(p.startswith("answer:") for p in decrypted)


# ---------------------------------------------------------------- Lecture 9: parsing limits

def test_TL9_07_oversized_json_is_refused_before_parsing(client, db):
    lab = exam_id(db, "Lab test")
    login(client, STUDENT)
    client.post(f"/exams/{lab}/start", base_url=BASE)
    res = client.post(f"/api/exams/{lab}/answers", data='{"question_id": 1, "option": 1, "pad": "' + "x" * 5000 + '"}',
                      content_type="application/json", base_url=BASE)
    assert res.status_code == 413


# ---------------------------------------------------------------- R1: no password in the source

def test_TL6_35_demo_password_is_not_in_the_source_and_is_private(tmp_path, monkeypatch):
    from examina import seed as seed_module
    source = Path(seed_module.__file__).read_text(encoding="utf-8")
    assert not re.search(r'PASSWORD\s*=\s*"', source)
    monkeypatch.delenv("EXAMINA_DEMO_PASSWORD", raising=False)
    first = seed_module.demo_password(tmp_path)
    assert len(first) >= 20 and seed_module.demo_password(tmp_path) == first      # generated once, then kept
    assert seed_module.demo_password(tmp_path / "other") != first                  # different per install
    monkeypatch.setenv("EXAMINA_DEMO_PASSWORD", "From-The-Environment-1")
    assert seed_module.demo_password(tmp_path) == "From-The-Environment-1"
