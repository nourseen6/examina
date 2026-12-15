"""Security Lab tests.

Two kinds:
1. Safety: the lab is off by default, answers only to localhost, and keeps its
   own database (these protect the real app).
2. Ground truth: every seeded vulnerability really is exploitable. This is what
   makes the lab usable for the scanner metrics in Lecture 5: we know exactly
   which flaws exist.
"""
import pytest

from examina import create_app
from examina.db import init_db
from examina.lab import flag_for
from conftest import TEST_PASSWORD
from examina.seed import seed
from test_step2_accounts import BASE, STUDENT, login


@pytest.fixture()
def lab_app(tmp_path):
    app = create_app(testing=True, instance_path=tmp_path / "instance", lab=True)
    with app.app_context():
        init_db()
        seed(TEST_PASSWORD)
    return app


@pytest.fixture()
def lab(lab_app):
    client = lab_app.test_client()
    assert login(client, STUDENT).status_code == 302
    return client


def flag(app, slug):
    with app.app_context():
        return flag_for(slug)


def get(client, path, **kw):
    return client.get(path, base_url=BASE, **kw)


def post(client, path, data):
    return client.post(path, data=data, base_url=BASE)


# ---------------------------------------------------------------- safety

def test_lab_is_off_by_default(client):
    login(client, STUDENT)
    assert client.get("/lab/", base_url=BASE).status_code == 404
    assert client.get("/lab/search-everything/search?q='", base_url=BASE).status_code == 404


def test_lab_answers_only_to_localhost(lab):
    assert get(lab, "/lab/").status_code == 200
    assert get(lab, "/lab/", environ_overrides={"REMOTE_ADDR": "10.0.0.5"}).status_code == 404


def test_lab_needs_an_examina_sign_in(lab_app):
    assert lab_app.test_client().get("/lab/", base_url=BASE).status_code == 302


def test_lab_attack_cannot_touch_the_real_database(lab_app, lab):
    get(lab, "/lab/search-everything/search?q=' UNION SELECT name, sql FROM sqlite_master --")
    html = get(lab, "/lab/search-everything/search?q=' UNION SELECT name, sql FROM sqlite_master --").get_data(as_text=True)
    assert "lab_vault" in html and "password_hash" not in html      # only lab tables are visible


def test_path_traversal_is_sandboxed_to_the_lab_folder(lab):
    assert get(lab, "/lab/dot-dot-slash/download?file=../../examina.db").status_code == 404
    assert get(lab, "/lab/dot-dot-slash/download?file=../../../../../../Windows/win.ini").status_code == 404


def test_flags_are_random_per_installation(tmp_path):
    flags = []
    for n in (1, 2):
        app = create_app(testing=True, instance_path=tmp_path / f"i{n}", lab=True)
        flags.append(flag(app, "search-everything"))
    assert flags[0] != flags[1] and flags[0].startswith("EXAMINA{")


def test_what_happened_unlocks_only_after_the_right_flag(lab_app, lab):
    slug = "search-everything"
    assert get(lab, f"/lab/{slug}/what-happened").status_code == 302
    assert post(lab, f"/lab/{slug}/flag", {"flag": "EXAMINA{guess}"}).status_code == 400
    assert post(lab, f"/lab/{slug}/flag", {"flag": flag(lab_app, slug)}).status_code == 302
    assert "Root cause" in get(lab, f"/lab/{slug}/what-happened").get_data(as_text=True)
    assert "1 / 6" in get(lab, "/lab/").get_data(as_text=True)


# ---------------------------------------------------------------- ground truth: each seeded flaw is real

def test_seeded_L3_role_from_the_browser(lab_app, lab):
    html = post(lab, "/lab/trust-the-browser/signup",
                {"uni_id": "abc", "name": "x", "role": "instructor"}).get_data(as_text=True)
    assert flag(lab_app, "trust-the-browser") in html


def test_seeded_L4_integer_wraparound(lab_app, lab):
    assert post(lab, "/lab/bonus-overflow/bonus", {"bonus": "50"}).status_code == 400      # upper bound works
    html = post(lab, "/lab/bonus-overflow/bonus", {"bonus": "-200"}).get_data(as_text=True)
    assert "146 / 100" in html and flag(lab_app, "bonus-overflow") in html


def test_seeded_L6_unsalted_md5_backup(lab_app, lab):
    import hashlib
    backup = get(lab, "/lab/weak-hashes/backup.sql").get_data(as_text=True)
    target = backup.split("dr.lab@lab.rst.edu.eg,")[1].split()[0]
    wordlist = ["123456", "password", "qwerty123", "sunshine2024", "letmein"]
    cracked = next(w for w in wordlist if hashlib.md5(w.encode()).hexdigest() == target)
    html = post(lab, "/lab/weak-hashes/staff-login", {"email": "dr.lab@lab.rst.edu.eg", "password": cracked}).get_data(as_text=True)
    assert flag(lab_app, "weak-hashes") in html


def test_seeded_L7_path_traversal(lab_app, lab):
    res = get(lab, "/lab/dot-dot-slash/download?file=../instructors/answer-key.txt")
    assert res.status_code == 200 and flag(lab_app, "dot-dot-slash") in res.get_data(as_text=True)


def test_seeded_L8_sql_injection_and_reflected_xss(lab_app, lab):
    html = get(lab, "/lab/search-everything/search?q=zzz' UNION SELECT label, secret FROM lab_vault --").get_data(as_text=True)
    assert flag(lab_app, "search-everything") in html
    html = get(lab, "/lab/search-everything/search?q=<b id=xss>hi</b>").get_data(as_text=True)
    assert "<b id=xss>hi</b>" in html                                       # not escaped: XSS


def test_seeded_L9_eval_injection(lab_app, lab):
    formula = "__import__('examina.lab.challenges.c9_formula', fromlist=['x']).LAB_SECRET"
    html = post(lab, "/lab/formula-runner/run", {"formula": formula}).get_data(as_text=True)
    assert flag(lab_app, "formula-runner") in html
