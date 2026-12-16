import hashlib
from pathlib import Path

import pytest

from examina import create_app, crypto
from examina.db import get_db
from rotate_keys import rotate_copy
from test_step2_accounts import INSTRUCTOR, enroll_and_sign_in_staff
from test_step4_files import GOOD_PDF, exam_id, upload, files_rows


def test_C07_key_rotation(app, client, db, tmp_path):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    eid = exam_id(db, "Final exam")
    assert upload(client, f"/instructor/exams/{eid}/attachment", GOOD_PDF).status_code == 302
    source = Path(app.instance_path)
    row = files_rows(db)[0]
    path = source / "uploads" / row["stored_name"]
    before_file = path.read_bytes()
    questions = db.execute("SELECT * FROM questions ORDER BY id").fetchall()
    staff = db.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL").fetchall()
    with app.app_context():
        expected = [(crypto.decrypt(q["content"], f"question:{q['exam_id']}"),
                     crypto.decrypt(q["answer_key"], f"answer:{q['exam_id']}")) for q in questions]
        expected_totp = {u["id"]: crypto.decrypt(u["totp_secret"], f"totp:user:{u['id']}") for u in staff}
        signature = crypto.sign("test receipt", "receipt")
        user_id = staff[0]["id"]
        pending = crypto.encrypt("test-pending-secret", f"totp:user:{user_id}")
    db.execute("UPDATE sessions SET pending_secret = ? WHERE user_id = ?", (pending, user_id))
    db.commit()
    rotated = rotate_copy(source, tmp_path / "rotated", "v2", "test.db")
    assert (source / "keys" / "data_v1.key").exists()
    assert path.read_bytes() == before_file
    assert not (rotated / "keys" / "data_v1.key").exists()
    assert (rotated / "keys" / "data_v2.key").exists()
    new_app = create_app(testing=True, instance_path=rotated)
    assert new_app.config["DATA_KEY_VERSION"] == "v2"
    with new_app.app_context():
        conn = get_db()
        after = conn.execute("SELECT * FROM questions ORDER BY id").fetchall()
        assert len(after) == len(expected)
        for q, (body, answer) in zip(after, expected):
            assert q["content"].startswith("v2:") and q["answer_key"].startswith("v2:")
            assert crypto.decrypt(q["content"], f"question:{q['exam_id']}") == body
            assert crypto.decrypt(q["answer_key"], f"answer:{q['exam_id']}") == answer
        for u in conn.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL"):
            assert u["totp_secret"].startswith("v2:")
            assert crypto.decrypt(u["totp_secret"], f"totp:user:{u['id']}") == expected_totp[u["id"]]
        session = conn.execute("SELECT pending_secret FROM sessions WHERE user_id = ? AND pending_secret IS NOT NULL", (user_id,)).fetchone()
        assert session["pending_secret"].startswith("v2:")
        assert crypto.decrypt(session["pending_secret"], f"totp:user:{user_id}") == "test-pending-secret"
        file = conn.execute("SELECT * FROM files WHERE id = ?", (row["id"],)).fetchone()
        raw = (rotated / "uploads" / file["stored_name"]).read_bytes()
        assert raw.startswith(b"v2:") and raw != before_file
        assert hashlib.sha256(raw).hexdigest() == file["sha256"]
        purpose = f"pdf:{file['kind']}:{file['owner_id']}:{file['exam_id']}:{file['stored_name']}"
        assert crypto.decrypt_bytes(raw.decode("ascii"), purpose) == GOOD_PDF
        assert crypto.verify_signature("test receipt", "receipt", signature)
        assert crypto.encrypt("new data", "test").startswith("v2:")


def test_C07_rotation_rejects_tampered_ciphertext(app, db, tmp_path):
    source = Path(app.instance_path)
    row = db.execute("SELECT id, content FROM questions LIMIT 1").fetchone()
    db.execute("UPDATE questions SET content = ? WHERE id = ?", ("v1:invalid", row["id"]))
    db.commit()
    key = source / "keys" / "data_v1.key"
    original_key = key.read_bytes()
    with pytest.raises(crypto.DecryptionError):
        rotate_copy(source, tmp_path / "bad-rotation", "v2", "test.db")
    assert key.read_bytes() == original_key
    assert not (source / "data-key-version").exists()
    assert not (tmp_path / "bad-rotation" / "data-key-version").exists()
