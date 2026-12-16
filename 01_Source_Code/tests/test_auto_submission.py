from datetime import timedelta

from examina import exams

from test_step3_exams import (
    start_lab_test,
    save,
    post
)


def test_I12_automatic_submission(app, client, db):
    eid, qids = start_lab_test(client, db)

    assert save(
        client,
        eid,
        {"question_id": qids[0], "option": 1}
    ).status_code == 200

    # An open exam must not be submitted.
    with app.app_context():
        assert exams.auto_submit_expired_attempts() == 0

    past = exams.to_utc_text(
        exams.utc_now() - timedelta(hours=3)
    )

    db.execute(
        "UPDATE exams SET starts_at = ? WHERE id = ?",
        (past, eid)
    )
    db.commit()

    # Submit without any browser request.
    with app.app_context():
        assert exams.auto_submit_expired_attempts() == 1

    attempt = db.execute(
        "SELECT * FROM attempts WHERE exam_id = ?",
        (eid,)
    ).fetchone()

    assert attempt["submitted_at"] is not None
    assert attempt["receipt_sig"] is not None
    assert attempt["score"] is not None

    with app.app_context():
        assert exams.receipt_is_valid(attempt)


def test_I12_auto_submission_runs_once(app, client, db):
    eid, _ = start_lab_test(client, db)

    past = exams.to_utc_text(
        exams.utc_now() - timedelta(hours=3)
    )

    db.execute(
        "UPDATE exams SET starts_at = ? WHERE id = ?",
        (past, eid)
    )
    db.commit()

    with app.app_context():
        assert exams.auto_submit_expired_attempts() == 1
        assert exams.auto_submit_expired_attempts() == 0


def test_I12_no_answer_changes_after_submission(
    app, client, db
):
    eid, qids = start_lab_test(client, db)

    post(client, f"/exams/{eid}/submit")

    response = save(
        client,
        eid,
        {"question_id": qids[0], "option": 2}
    )

    assert response.status_code == 409