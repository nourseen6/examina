"""Fuzzing (Lecture 5): throw random and malformed input at every form and API.

The rule: whatever arrives, the server answers with a controlled status
(2xx, 3xx, 4xx) and never crashes with a 500. A 500 means an input path the
validation did not foresee.

The random generator has a fixed seed, so a failure can be reproduced exactly.
"""
import random

import pytest

from test_step2_accounts import ADMIN, BASE, INSTRUCTOR, STUDENT, enroll_and_sign_in_staff, login

SEED = 404
CASES = 120

NASTY = [
    "", " ", "'", "\"", "' OR '1'='1", "%", "_", "\\", "../../etc/passwd", "<script>alert(1)</script>",
    "\x00", "‮", "﻿", "٢٠٢٣٠١٤٥", "𝟘𝟙𝟚", "A" * 5000, "-1", "0", "99999999999999999999999",
    "1e308", "NaN", "None", "null", "true", "[]", "{}", "%00", "%n%s%x", "${7*7}", "{{7*7}}",
]


def rand_text(rng):
    if rng.random() < 0.5:
        return rng.choice(NASTY)
    alphabet = [chr(rng.randint(0, 0x2FF)) for _ in range(40)] + list("0123456789-_.@'\"<>%")
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))


def rand_json(rng):
    pick = rng.randint(0, 6)
    return [rand_text(rng), {}, [], {"question_id": rand_text(rng), "option": rand_text(rng)},
            {"question_id": rng.randint(-10**12, 10**12), "option": rng.randint(-10, 10)},
            {"question_id": 1, "option": 2, rand_text(rng)[:20] or "x": 1}, None][pick]


def check(res, what):
    assert res.status_code < 500, f"{what} -> {res.status_code}"


FORMS = {
    "/login": ["identifier", "password"],
    "/signup": ["university_id", "full_name", "email", "password", "agree", "role"],
}


@pytest.mark.parametrize("path", list(FORMS))
def test_fuzz_public_forms(client, path):
    rng = random.Random(f"{SEED}{path}")
    for _ in range(CASES):
        data = {f: rand_text(rng) for f in FORMS[path] if rng.random() < 0.85}
        check(client.post(path, data=data, base_url=BASE, environ_overrides={"REMOTE_ADDR": f"10.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}"}), path)


def test_fuzz_instructor_forms(app, client, db):
    rng = random.Random(f"{SEED}instructor")
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    draft = db.execute("SELECT id FROM exams WHERE status = 'draft'").fetchone()["id"]
    for _ in range(CASES):
        exam = {f: rand_text(rng) for f in ("title", "course_id", "starts_at", "duration_min")}
        check(client.post("/instructor/exams/new", data=exam, base_url=BASE), "new exam")
        question = {f: rand_text(rng) for f in ("body", "option_1", "option_2", "option_3", "option_4", "correct_option", "marks")}
        check(client.post(f"/instructor/exams/{draft}/questions", data=question, base_url=BASE), "add question")


def test_fuzz_exam_room_and_api(client, db):
    rng = random.Random(f"{SEED}room")
    login(client, STUDENT)
    lab = db.execute("SELECT id FROM exams WHERE title = 'Lab test'").fetchone()["id"]
    client.post(f"/exams/{lab}/start", base_url=BASE)
    for _ in range(CASES):
        check(client.get(f"/exams/{lab}/room", query_string={"q": rand_text(rng)}, base_url=BASE), "room q")
        check(client.get("/search", query_string={"q": rand_text(rng)}, base_url=BASE), "search")
    for i in range(55):                       # under the 60/min API limit
        body = rand_json(rng)
        if i % 3 == 0:                        # sometimes not even valid JSON
            res = client.post(f"/api/exams/{lab}/answers", data=rand_text(rng), content_type="application/json", base_url=BASE)
        else:
            res = client.post(f"/api/exams/{lab}/answers", json=body, base_url=BASE)
        check(res, f"answers api {body!r:.60}")


def test_fuzz_admin_search(app, client):
    rng = random.Random(f"{SEED}admin")
    enroll_and_sign_in_staff(app, client, ADMIN)
    for _ in range(CASES):
        check(client.get("/admin/users", query_string={"q": rand_text(rng)}, base_url=BASE), "admin search")


def test_fuzz_url_ids(client):
    rng = random.Random(f"{SEED}ids")
    login(client, STUDENT)
    for _ in range(CASES):
        n = rng.choice(["0", "-1", "99999999999999999999999", "abc", "1.5", "%2e%2e", "1;DROP"])
        for pattern in ("/exams/{}", "/exams/{}/receipt", "/instructor/exams/{}", "/api/exams/{}/timer"):
            check(client.get(pattern.format(n), base_url=BASE), pattern)
