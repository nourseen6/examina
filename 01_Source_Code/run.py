"""Start eXamina on https://localhost:8443.

    python run.py           start the server (creates the database on first run)
    python run.py --reset   wipe the database and reload the fictional demo data
    python run.py --lab     also open the eXamina Security Lab (intentionally vulnerable,
                            localhost only) at https://localhost:8443/lab/
"""
import os
import sys
from pathlib import Path
from threading import Event, Thread
from examina import exams

from werkzeug.serving import WSGIRequestHandler

from examina import create_app
from examina.certs import ensure_local_cert
from examina.db import init_db
from examina.seed import DEMO_PASSWORD_FILE, demo_password, seed

HOST, PORT = "127.0.0.1", 8443  # Localhost only: never exposed to the network.


class QuietRequestHandler(WSGIRequestHandler):
    """Lecture 8: do not advertise the server software and its version.
    The default header was "Server: Werkzeug/3.1.9 Python/3.14.3" (finding R4),
    which tells an attacker exactly which known bugs to try."""

    def version_string(self) -> str:
        return "eXamina"

def submission_worker(app, stop_event):
    """Check for expired exams every five seconds."""

    while not stop_event.is_set():
        try:
            with app.app_context():
                exams.auto_submit_expired_attempts()

        except Exception:
            app.logger.exception(
                "Automatic submission worker failed"
            )

        stop_event.wait(5)




def main() -> None:

    lab = "--lab" in sys.argv
    app = create_app(lab=lab)
    reset = "--reset" in sys.argv
    if reset or not Path(app.config["DATABASE"]).exists():
        with app.app_context():
            init_db()
            seed(demo_password(app.instance_path))
        print("Database ready with fictional demo data.")
        if not os.environ.get("EXAMINA_DEMO_PASSWORD"):
            # The password itself is never printed (console output ends up in logs).
            print(f"Demo password: see instance/{DEMO_PASSWORD_FILE}")
    if lab:
        from examina.lab import init_lab
        init_lab(app, reset=reset)
        print("!! Security Lab ON (intentionally vulnerable, localhost only): https://localhost:8443/lab/")

    cert, key = ensure_local_cert(app.config["CERT_DIR"])
    print(f"eXamina running on https://localhost:{PORT}")
    
    stop_event = Event()

    worker = Thread(
        target=submission_worker,
        args=(app, stop_event),
        daemon=True,
        name="exam-submission-worker"
    )

    worker.start()

    print("Automatic submission worker started.")

    try:
        app.run(
            host=HOST,
            port=PORT,
            ssl_context=(cert, key),
            debug=False,
            use_reloader=False,
            request_handler=QuietRequestHandler
        )

    finally:
        stop_event.set()
        worker.join(timeout=6)    


if __name__ == "__main__":
    main()
