"""Step 3 tests: exams, questions, the exam room, grading, receipts, search.

Each security test performs the attack for real against the running app and
checks that it is stopped (and logged where that matters).
Test IDs continue from Step 2 and match the Security Testing Report.
"""
from datetime import timedelta

import pytest

from examina import exams
from test_step2_accounts import ADMIN, BASE, INSTRUCTOR, STUDENT, enroll_and_sign_in_staff, events, get, login

OTHER_INSTRUCTOR = "hany.fouad@rst.edu.eg"


# ---------------------------------------------------------------- helpers

def exam_id(db, title):
    return db.execute("SELECT id FROM exams WHERE title = ?", (title,)).fetchone()["id"]


def post(client, path, data=None):
    return client.post(path, data=data or {}, base_url=BASE)


def save(client, eid, payload):
    return client.post(f"/api/exams/{eid}/answers", json=payload, base_url=BASE)


def start_lab_test(client, db):
    """Sara starts the open 'Lab test'. Returns (exam_id, question ids)."""
    eid = exam_id(db, "Lab test")
    assert login(client, STUDENT).status_code == 302
    assert post(client, f"/exams/{eid}/start").status_code == 302
    qids = [r["id"] for r in db.execute("SELECT id FROM questions WHERE exam_id = ? ORDER BY position", (eid,))]
    return eid, qids


def new_exam_form(**changes):
    form = {"title": "Week 9 quiz", "course_id": "1", "starts_at": "2030-01-10T10:00", "duration_min": "30"}
    form.update(changes)
    return form


QUESTION = {"body": "Which header blocks framing?", "option_1": "CSP frame-ancestors", "option_2": "ETag",
            "option_3": "Accept", "option_4": "Vary", "correct_option": "1", "marks": "2"}


# ---------------------------------------------------------------- functionality

def test_instructor_creates_exam_adds_question_and_publishes(app, client, db):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    res = post(client, "/instructor/exams/new", new_exam_form())
    assert res.status_code == 302
    eid = int(res.headers["Location"].rstrip("/").split("/")[-1])
    row = db.execute("SELECT * FROM exams WHERE id = ?", (eid,)).fetchone()
    assert row["status"] == "draft" and row["starts_at"] == "2030-01-10 08:00:00"   # Cairo 10:00 = 08:00 UTC
    assert post(client, f"/instructor/exams/{eid}/questions", QUESTION).status_code == 302
    assert post(client, f"/instructor/exams/{eid}/publish").status_code == 302
    assert db.execute("SELECT status FROM exams WHERE id = ?", (eid,)).fetchone()["status"] == "published"
    # Published exams are frozen.
    assert post(client, f"/instructor/exams/{eid}/questions", QUESTION).status_code == 409


def test_student_takes_exam_and_gets_a_valid_receipt(app, client, db):
    eid, qids = start_lab_test(client, db)
    page = get(client, f"/exams/{eid}/room?q=1").get_data(as_text=True)
    assert "Question 1 of 3" in page
    with app.app_context():
        key = {q["id"]: q["correct"] for q in exams.questions(eid, with_answers=True)}
    for qid in qids[:2]:
        assert save(client, eid, {"question_id": qid, "option": key[qid]}).get_json()["ok"]
    res = post(client, f"/exams/{eid}/submit")
    assert res.headers["Location"].endswith(f"/exams/{eid}/receipt")
    attempt = db.execute("SELECT * FROM attempts WHERE exam_id = ?", (eid,)).fetchone()
    assert attempt["score"] == 2 and attempt["receipt_code"].startswith("EXM-")
    with app.app_context():
        assert exams.receipt_is_valid(attempt)
    assert "Signature valid" in get(client, f"/exams/{eid}/receipt").get_data(as_text=True)


def test_search_finds_exams_for_each_role(app, client):
    login(client, STUDENT)
    assert "Lab test" in get(client, "/search?q=lab").get_data(as_text=True)
    client.post("/logout", base_url=BASE)
    enroll_and_sign_in_staff(app, client, ADMIN)
    assert "sara.ahmed@rst.edu.eg" in get(client, "/admin/users?q=sara").get_data(as_text=True)


# ---------------------------------------------------------------- Lecture 3: validation

@pytest.mark.parametrize("changes", [
    {"title": "<script>alert(1)</script>"},
    {"title": "ab"},
    {"duration_min": "0"},
    {"duration_min": "9999"},
    {"duration_min": "30.5"},
    {"duration_min": "99999999999999999999"},
    {"starts_at": "tomorrow"},
    {"course_id": "999"},
])
def test_TL3_07_exam_form_rejects_bad_values(app, client, db, changes):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    before = db.execute("SELECT COUNT(*) AS n FROM exams").fetchone()["n"]
    assert post(client, "/instructor/exams/new", new_exam_form(**changes)).status_code == 400
    assert db.execute("SELECT COUNT(*) AS n FROM exams").fetchone()["n"] == before


@pytest.mark.parametrize("payload", [
    {"question_id": 1, "option": 5},                 # out of range
    {"question_id": 1, "option": 0},
    {"question_id": 1, "option": "2; DROP TABLE answers"},
    {"question_id": 1, "option": True},              # bool is an int in Python
    {"question_id": 1, "option": 2, "score": 100},   # extra field: mass assignment
    {"option": 2},                                   # missing field
    ["question_id", 1],                              # not an object
])
def test_TL3_08_answer_api_accepts_only_the_exact_shape(client, db, payload):
    eid, qids = start_lab_test(client, db)
    if isinstance(payload, dict) and "question_id" in payload:
        payload["question_id"] = qids[0]
    res = save(client, eid, payload)
    assert res.status_code == 400 and res.get_json()["ok"] is False
    assert db.execute("SELECT COUNT(*) AS n FROM answers").fetchone()["n"] == 3   # only Sara's seeded Quiz 2 answers


# ---------------------------------------------------------------- Lecture 4: boundaries

@pytest.mark.parametrize("q", ["0", "-1", "4", "9999", "1e3", "abc", "99999999999999999999"])
def test_TL4_02_question_number_outside_the_exam_is_refused(client, db, q):
    eid, _ = start_lab_test(client, db)
    assert get(client, f"/exams/{eid}/room?q={q}").status_code == 404
    assert events(db, "bounds_rejected")


# ---------------------------------------------------------------- Lecture 6/8: object-level access (IDOR)

def test_TL6_22_instructor_cannot_open_another_instructors_exam(app, client, db):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    hany_exam = exam_id(db, "Lab test")
    for path in (f"/instructor/exams/{hany_exam}", f"/instructor/exams/{hany_exam}/results",
                 f"/instructor/exams/{hany_exam}/edit"):
        assert get(client, path).status_code == 404
    assert post(client, f"/instructor/exams/{hany_exam}/delete").status_code == 404
    assert db.execute("SELECT 1 FROM exams WHERE id = ?", (hany_exam,)).fetchone()
    assert events(db, "idor_blocked")


def test_TL6_23_student_cannot_open_draft_or_save_to_another_exam(client, db):
    eid, _ = start_lab_test(client, db)
    draft = exam_id(db, "Midterm practice")
    assert get(client, f"/exams/{draft}").status_code == 404
    # A question that belongs to a different exam, posted through this exam's API.
    other_q = db.execute("SELECT id FROM questions WHERE exam_id != ? LIMIT 1", (eid,)).fetchone()["id"]
    assert save(client, eid, {"question_id": other_q, "option": 1}).status_code == 404
    # The API of an exam the student never started.
    final = exam_id(db, "Final exam")
    assert save(client, final, {"question_id": other_q, "option": 1}).status_code == 404


def test_TL6_24_correct_answers_never_reach_the_exam_room(client, db):
    eid, _ = start_lab_test(client, db)
    html = "".join(get(client, f"/exams/{eid}/room?q={n}").get_data(as_text=True) for n in (1, 2, 3))
    assert "correct" not in html.lower()


def test_TL6_25_staff_cannot_use_the_answers_api(app, client, db):
    enroll_and_sign_in_staff(app, client, OTHER_INSTRUCTOR)
    eid = exam_id(db, "Lab test")
    assert save(client, eid, {"question_id": 1, "option": 1}).status_code == 403


def test_TL6_26_anonymous_api_call_is_refused(client, db):
    assert save(client, exam_id(db, "Lab test"), {"question_id": 1, "option": 1}).status_code == 401


# ---------------------------------------------------------------- Lecture 6: time and one attempt

def test_TL6_27_exam_cannot_start_before_its_time(client, db):
    login(client, STUDENT)
    final = exam_id(db, "Final exam")                  # starts in 8 days
    assert post(client, f"/exams/{final}/start").status_code == 409
    assert not db.execute("SELECT 1 FROM attempts WHERE exam_id = ?", (final,)).fetchone()


def test_TL6_28_saving_after_the_deadline_is_refused_and_attempt_is_submitted(client, db):
    eid, qids = start_lab_test(client, db)
    save(client, eid, {"question_id": qids[0], "option": 1})
    past = exams.to_utc_text(exams.utc_now() - timedelta(hours=2))
    db.execute("UPDATE exams SET starts_at = ? WHERE id = ?", (past, eid))
    db.commit()
    res = save(client, eid, {"question_id": qids[1], "option": 1})
    assert res.status_code == 409
    assert get(client, f"/exams/{eid}").status_code == 200       # the lobby closes the attempt
    attempt = db.execute("SELECT * FROM attempts WHERE exam_id = ?", (eid,)).fetchone()
    assert attempt["submitted_at"] and attempt["receipt_sig"]


def test_TL6_29_one_attempt_only(client, db):
    eid, qids = start_lab_test(client, db)
    post(client, f"/exams/{eid}/start")                          # start again
    assert db.execute("SELECT COUNT(*) AS n FROM attempts WHERE exam_id = ?", (eid,)).fetchone()["n"] == 1
    post(client, f"/exams/{eid}/submit")
    assert save(client, eid, {"question_id": qids[0], "option": 2}).status_code == 409   # no changes after submit
    first = db.execute("SELECT receipt_code FROM attempts WHERE exam_id = ?", (eid,)).fetchone()["receipt_code"]
    post(client, f"/exams/{eid}/submit")                         # submit again: same receipt, no re-grade
    assert db.execute("SELECT receipt_code FROM attempts WHERE exam_id = ?", (eid,)).fetchone()["receipt_code"] == first


# ---------------------------------------------------------------- Lecture 6/9: integrity of results

def test_TL6_30_editing_a_score_in_the_database_breaks_the_receipt(app, client, db):
    quiz = exam_id(db, "Quiz 2")
    db.execute("UPDATE attempts SET score = 3 WHERE exam_id = ?", (quiz,))      # attacker with DB access
    db.commit()
    attempt = db.execute("SELECT * FROM attempts WHERE exam_id = ?", (quiz,)).fetchone()
    with app.app_context():
        assert not exams.receipt_is_valid(attempt)
    enroll_and_sign_in_staff(app, client, OTHER_INSTRUCTOR)
    page = get(client, f"/instructor/exams/{quiz}/results").get_data(as_text=True)
    assert "Changed" in page
    assert events(db, "receipt_mismatch")[0]["severity"] == "critical"


def test_TL6_31_editing_an_answer_breaks_the_receipt(app, db):
    quiz = exam_id(db, "Quiz 2")
    attempt = db.execute("SELECT * FROM attempts WHERE exam_id = ?", (quiz,)).fetchone()
    db.execute("UPDATE answers SET chosen_option = 4 WHERE attempt_id = ? AND chosen_option = 1", (attempt["id"],))
    db.commit()
    with app.app_context():
        assert not exams.receipt_is_valid(attempt)


# ---------------------------------------------------------------- Lecture 8: injection through search

@pytest.mark.parametrize("q", ["' OR '1'='1", "%' --", "lab' UNION SELECT email, password_hash, 1, 1 FROM users --"])
def test_TL8_01_sql_injection_in_search_returns_nothing_extra(client, q):
    login(client, STUDENT)
    html = get(client, f"/search?q={q}").get_data(as_text=True)
    assert "0 results" in html and "$2b$" not in html


def test_TL8_02_like_wildcards_are_treated_as_text(app, client):
    enroll_and_sign_in_staff(app, client, ADMIN)
    html = get(client, "/admin/users?q=%25").get_data(as_text=True)       # "%" would match everyone
    assert "No users match" in html


def test_TL8_03_reflected_xss_in_search_is_escaped(client):
    login(client, STUDENT)
    html = get(client, "/search?q=<script>alert(1)</script>").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_TL8_04_stored_xss_in_a_question_is_escaped(app, client, db):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    eid = exam_id(db, "Midterm practice")
    evil = dict(QUESTION, body='<img src=x onerror="alert(1)"> what?')
    assert post(client, f"/instructor/exams/{eid}/questions", evil).status_code == 302
    html = get(client, f"/instructor/exams/{eid}").get_data(as_text=True)
    assert "<img src=x" not in html and "&lt;img src=x" in html


# ---------------------------------------------------------------- Lecture 9: bounded work

def test_TL9_03_autosave_api_is_rate_limited(client, db):
    eid, qids = start_lab_test(client, db)
    codes = [save(client, eid, {"question_id": qids[0], "option": 1}).status_code for _ in range(61)]
    assert codes[:60].count(200) == 60 and codes[60] == 429


def test_TL9_04_admin_can_disable_an_account_and_it_is_signed_out(app, client, db):
    from conftest import TEST_PASSWORD

    other = app.test_client()
    login(other, STUDENT)

    assert get(other, "/student").status_code == 200

    enroll_and_sign_in_staff(app, client, ADMIN)

    sara = db.execute(
        "SELECT id FROM users WHERE email = ?",
        (STUDENT,)
    ).fetchone()["id"]

    assert post(
        client,
        f"/admin/users/{sara}/active",
        {"reauth_password": TEST_PASSWORD}
    ).status_code == 302

    assert get(other, "/student").status_code == 302
    assert login(other, STUDENT).status_code == 401


@pytest.mark.parametrize("role", ["admin", "instructor"])
@pytest.mark.parametrize("credential", ["missing", "wrong", "correct"])
def test_AZ11_staff_reauthentication(
    app, client, db, role, credential
):
    from conftest import TEST_PASSWORD

    if role == "admin":
        enroll_and_sign_in_staff(app, client, ADMIN)

        sara = db.execute(
            "SELECT id FROM users WHERE email = ?",
            (STUDENT,)
        ).fetchone()["id"]

        path = f"/admin/users/{sara}/active"

    else:
        enroll_and_sign_in_staff(app, client, INSTRUCTOR)

        eid = exam_id(db, "Final exam")

        past = exams.to_utc_text(
            exams.utc_now() - timedelta(hours=3)
        )

        db.execute(
            "UPDATE exams SET starts_at = ? WHERE id = ?",
            (past, eid)
        )
        db.commit()

        path = f"/instructor/exams/{eid}/release"

    data = {}

    if credential == "wrong":
        data["reauth_password"] = "Wrong-password-123"

    elif credential == "correct":
        data["reauth_password"] = TEST_PASSWORD

    response = post(client, path, data)
    allowed = credential == "correct"

    assert response.status_code == (302 if allowed else 403)

    if role == "admin":
        row = db.execute(
            "SELECT is_active FROM users WHERE id = ?",
            (sara,)
        ).fetchone()

        assert row["is_active"] == (0 if allowed else 1)

    else:
        row = db.execute(
            "SELECT status FROM exams WHERE id = ?",
            (eid,)
        ).fetchone()

        assert row["status"] == (
            "results_out" if allowed else "published"
        )

    assert events(
        db,
        "reauth_success" if allowed else "reauth_failed"
    )


def test_AZ11_reauthentication_lockout(app, client, db):
    from conftest import TEST_PASSWORD

    enroll_and_sign_in_staff(app, client, ADMIN)

    sara = db.execute(
        "SELECT id FROM users WHERE email = ?",
        (STUDENT,)
    ).fetchone()["id"]

    path = f"/admin/users/{sara}/active"

    for attempt in range(5):
        response = post(
            client,
            path,
            {"reauth_password": "Wrong-password-123"}
        )

        assert response.status_code == (
            429 if attempt == 4 else 403
        )

    response = post(
        client,
        path,
        {"reauth_password": TEST_PASSWORD}
    )

    assert response.status_code == 429

    assert db.execute(
        "SELECT is_active FROM users WHERE id = ?",
        (sara,)
    ).fetchone()["is_active"] == 1


