"""Step 4 tests: secure upload and download (Lecture 7, parts of 9).

Every test sends a real malicious or broken file, or tries to read a file it
should not, and checks the app refuses (and logs where it matters).
"""
import io
import sqlite3
from pathlib import Path

import pytest

from examina import exams
from test_step2_accounts import BASE, INSTRUCTOR, STUDENT, enroll_and_sign_in_staff, events, get, login

GOOD_PDF = (b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")
OTHER_STUDENT = "youssef.adel@rst.edu.eg"


def exam_id(db, title):
    return db.execute("SELECT id FROM exams WHERE title = ?", (title,)).fetchone()["id"]


def upload(client, path, content, name="paper.pdf", mimetype="application/pdf"):
    return client.post(path, data={"pdf": (io.BytesIO(content), name, mimetype)},
                       content_type="multipart/form-data", base_url=BASE)


def files_rows(db):
    return db.execute("SELECT * FROM files ORDER BY id").fetchall()


def upload_dir(app):
    return Path(app.config["UPLOAD_DIR"])


@pytest.fixture()
def laila(app, client):
    enroll_and_sign_in_staff(app, client, INSTRUCTOR)
    return client


def open_exam(db, eid):
    db.execute("UPDATE exams SET starts_at = ? WHERE id = ?", (exams.to_utc_text(exams.utc_now()), eid))
    db.commit()


# ---------------------------------------------------------------- functionality

def test_instructor_uploads_paper_and_student_downloads_it_after_opening(app, laila, db):
    final = exam_id(db, "Final exam")
    assert upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF, "Final paper.pdf").status_code == 302
    row = files_rows(db)[0]
    student = app.test_client()
    login(student, STUDENT)
    assert get(student, f"/files/{row['id']}").status_code == 404          # not open yet: no early leak
    open_exam(db, final)
    res = get(student, f"/files/{row['id']}")
    assert res.status_code == 200 and res.data == GOOD_PDF


def test_student_uploads_answer_sheet_and_instructor_sees_it(app, client, db):
    lab = exam_id(db, "Lab test")
    login(client, STUDENT)
    client.post(f"/exams/{lab}/start", base_url=BASE)
    res = upload(client, f"/exams/{lab}/answer-sheet", GOOD_PDF, "my working.pdf")
    assert "upload=ok" in res.headers["Location"]
    hany = app.test_client()
    enroll_and_sign_in_staff(app, hany, "hany.fouad@rst.edu.eg")
    sheet = files_rows(db)[0]
    assert get(hany, f"/files/{sheet['id']}").data == GOOD_PDF


# ---------------------------------------------------------------- type, content, size

@pytest.mark.parametrize("name", ["virus.exe", "paper.pdf.exe", "paper", "paper.php", "paper.html", ".pdf"])
def test_TL7_01_only_pdf_names_are_accepted(laila, db, name):
    final = exam_id(db, "Final exam")
    assert upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF, name).status_code == 400
    assert not files_rows(db)


@pytest.mark.parametrize("content", [b"MZ\x90\x00 windows program", b"<html><script>alert(1)</script></html>",
                                     b"%PDF-1.4 but cut off", b"\x89PNG\r\n\x1a\n image"])
def test_TL7_02_content_must_really_be_a_pdf(laila, db, content):
    final = exam_id(db, "Final exam")
    # The name and the browser's content type both claim PDF: the bytes decide.
    assert upload(laila, f"/instructor/exams/{final}/attachment", content, "looks-fine.pdf").status_code == 400
    assert events(db, "upload_rejected")


def test_TL7_03_size_is_counted_while_reading(app, laila, db):
    final = exam_id(db, "Final exam")
    big = b"%PDF-1.4\n" + b"0" * (app.config["MAX_UPLOAD_BYTES"]) + b"\n%%EOF\n"
    assert upload(laila, f"/instructor/exams/{final}/attachment", big).status_code in (400, 413)
    assert not files_rows(db)


@pytest.mark.parametrize("active", [b"/OpenAction << /S /JavaScript /JS (app.alert(1)) >>", b"/Launch /F (cmd.exe)",
                                    b"/EmbeddedFile", b"/J#61vaScript (x)"])
def test_TL9_05_pdf_with_active_content_is_refused(laila, db, active):
    final = exam_id(db, "Final exam")
    evil = GOOD_PDF.replace(b"trailer", active + b"\ntrailer")
    assert upload(laila, f"/instructor/exams/{final}/attachment", evil).status_code == 400


# ---------------------------------------------------------------- names, paths, storage

@pytest.mark.parametrize("name", [
    "../../exam.pdf",
    "../../../examina/exam-paper.pdf",
    "folder/exam.pdf",
    r"..\exam.pdf",
    "exam..pdf",
])
def test_TL7_04_unsafe_filename_is_rejected(laila, db, name):
    final = exam_id(db, "Final exam")

    res = upload(
        laila,
        f"/instructor/exams/{final}/attachment",
        GOOD_PDF,
        name
    )

    assert res.status_code == 400
    assert not files_rows(db)
    assert events(db, "upload_rejected")


def test_TL7_04_valid_filename_is_accepted(app, laila, db):
    final = exam_id(db, "Final exam")

    res = upload(
        laila,
        f"/instructor/exams/{final}/attachment",
        GOOD_PDF,
        "exam-paper.pdf"
    )

    assert res.status_code == 302

    row = files_rows(db)[0]
    assert row["original_name"] == "exam-paper.pdf"
    assert len(row["stored_name"]) == 36
    assert row["stored_name"].endswith(".pdf")

    stored = upload_dir(app) / row["stored_name"]

    assert stored.exists()
    assert stored.read_bytes() != GOOD_PDF
    assert stored.resolve().parent == upload_dir(app).resolve()


def test_TL7_05_uploads_are_not_reachable_as_web_pages(app, laila, db):
    final = exam_id(db, "Final exam")
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF)
    stored = files_rows(db)[0]["stored_name"]
    for path in (f"/static/{stored}", f"/uploads/{stored}", f"/instance/uploads/{stored}"):
        assert get(laila, path).status_code == 404


def test_TL7_06_tampered_stored_name_in_the_database_is_not_followed(app, laila, db):
    final = exam_id(db, "Final exam")
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF)
    db.execute("UPDATE files SET stored_name = '../secret_key'")
    db.commit()
    fid = files_rows(db)[0]["id"]
    res = get(laila, f"/files/{fid}")
    assert res.status_code == 409 and b"secret" not in res.data
    assert events(db, "file_path_rejected")[0]["severity"] == "critical"


def test_TL7_07_temporary_files_are_removed_after_a_rejection(app, laila, db):
    final = exam_id(db, "Final exam")
    upload(laila, f"/instructor/exams/{final}/attachment", b"not a pdf", "x.pdf")
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF, "x.pdf")
    assert list((upload_dir(app) / "tmp").iterdir()) == []


# ---------------------------------------------------------------- who may read what

def test_TL7_08_other_users_cannot_download(app, client, db):
    lab = exam_id(db, "Lab test")
    login(client, STUDENT)
    client.post(f"/exams/{lab}/start", base_url=BASE)
    upload(client, f"/exams/{lab}/answer-sheet", GOOD_PDF)
    sheet = files_rows(db)[0]["id"]
    other = app.test_client()
    login(other, OTHER_STUDENT)                                          # another student
    assert get(other, f"/files/{sheet}").status_code == 404
    laila = app.test_client()
    enroll_and_sign_in_staff(app, laila, INSTRUCTOR)                    # an instructor of another course
    assert get(laila, f"/files/{sheet}").status_code == 404
    admin = app.test_client()
    enroll_and_sign_in_staff(app, admin, "omar.khaled@rst.edu.eg")      # least privilege: not the admin either
    assert get(admin, f"/files/{sheet}").status_code == 404
    assert app.test_client().get(f"/files/{sheet}", base_url=BASE).status_code == 302   # anonymous
    assert len(events(db, "idor_blocked")) >= 3


def test_TL7_09_answer_sheet_only_while_the_attempt_is_open(client, db):
    lab = exam_id(db, "Lab test")
    login(client, STUDENT)
    client.post(f"/exams/{lab}/start", base_url=BASE)
    client.post(f"/exams/{lab}/submit", base_url=BASE)
    assert upload(client, f"/exams/{lab}/answer-sheet", GOOD_PDF).status_code == 409


def test_TL7_10_upload_to_a_started_exam_is_refused(app, client, db):
    enroll_and_sign_in_staff(app, client, "hany.fouad@rst.edu.eg")
    lab = exam_id(db, "Lab test")                                       # already open
    assert upload(client, f"/instructor/exams/{lab}/attachment", GOOD_PDF).status_code == 409


# ---------------------------------------------------------------- never executed

def test_TL7_11_downloads_are_attachments_the_browser_will_not_run(app, laila, db):
    final = exam_id(db, "Final exam")
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF, "Final.pdf")
    res = get(laila, f"/files/{files_rows(db)[0]['id']}")
    assert res.headers["Content-Type"] == "application/pdf"
    assert res.headers["Content-Disposition"].startswith("attachment")
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert "sandbox" in res.headers["Content-Security-Policy"]
    assert res.headers["Cache-Control"] == "no-store"


# ---------------------------------------------------------------- integrity and least privilege

def test_TL9_06_file_changed_on_disk_is_refused(app, laila, db):
    final = exam_id(db, "Final exam")
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF)
    row = files_rows(db)[0]
    path = upload_dir(app) / row["stored_name"]
    path.write_bytes(GOOD_PDF.replace(b"/Count 0", b"/Count 9"))      # same size, different bytes
    assert get(laila, f"/files/{row['id']}").status_code == 409
    assert events(db, "file_integrity_failed")[0]["severity"] == "critical"


def test_TL7_12_report_connection_is_read_only(app):
    from examina.db import get_ro_db
    with app.app_context():
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            get_ro_db().execute("UPDATE users SET role = 'admin'")


def test_TL7_13_replacing_a_file_removes_the_old_one(app, laila, db):
    final = exam_id(db, "Final exam")
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF, "v1.pdf")
    first = files_rows(db)[0]["stored_name"]
    upload(laila, f"/instructor/exams/{final}/attachment", GOOD_PDF, "v2.pdf")
    rows = files_rows(db)
    assert len(rows) == 1 and rows[0]["original_name"] == "v2.pdf"
    assert not (upload_dir(app) / first).exists()

def test_C03_pdf_encryption_at_rest(app, laila, db):
    final = exam_id(db, "Final exam")

    response = upload(
        laila,
        f"/instructor/exams/{final}/attachment",
        GOOD_PDF
    )

    assert response.status_code == 302

    row = files_rows(db)[0]
    stored = upload_dir(app) / row["stored_name"]
    encrypted = stored.read_bytes()

    # The PDF must not be readable on disk.
    assert encrypted != GOOD_PDF
    assert not encrypted.startswith(b"%PDF-")
    assert GOOD_PDF not in encrypted

    # An authorized user gets the original PDF.
    response = get(laila, f"/files/{row['id']}")

    assert response.status_code == 200
    assert response.data == GOOD_PDF


@pytest.mark.parametrize("marker", [
    b"/OpenAction",
    b"/AA",
    b"/AcroForm",
    b"/EmbeddedFiles",
    b"/URI",
    b"/Encrypt",
    b"/Type /ObjStm",
    b"/Type /Obj#53tm",
])
def test_TL9_08_unsafe_pdf_features(laila, db, marker):
    final = exam_id(db, "Final exam")

    unsafe_pdf = GOOD_PDF.replace(
        b"trailer",
        marker + b"\ntrailer"
    )

    response = upload(
        laila,
        f"/instructor/exams/{final}/attachment",
        unsafe_pdf
    )

    assert response.status_code == 400
    assert not files_rows(db)
    assert events(db, "upload_rejected")


def test_TL9_09_pdf_trailing_data(laila, db):
    final = exam_id(db, "Final exam")

    unsafe_pdf = GOOD_PDF + b"unexpected trailing data"

    response = upload(
        laila,
        f"/instructor/exams/{final}/attachment",
        unsafe_pdf
    )

    assert response.status_code == 400
    assert not files_rows(db)
