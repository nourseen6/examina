"""Start eXamina on https://localhost:8443.

    python run.py           start the server (creates the database on first run)
    python run.py --reset   wipe the database and reload the fictional demo data
    python run.py --lab     also open the eXamina Security Lab (intentionally vulnerable,
                            localhost only) at https://localhost:8443/lab/
"""
import os
import sys
from pathlib import Path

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
    app.run(host=HOST, port=PORT, ssl_context=(cert, key), debug=False, use_reloader=False,
            request_handler=QuietRequestHandler)


if __name__ == "__main__":
    main()
