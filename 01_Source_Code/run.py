"""Start eXamina on https://localhost:8443.

    python run.py           start the server (creates the database on first run)
    python run.py --reset   wipe the database and reload the fictional demo data
"""
import sys
from pathlib import Path

from examina import create_app
from examina.certs import ensure_local_cert
from examina.db import init_db
from examina.seed import seed

HOST, PORT = "127.0.0.1", 8443  # Localhost only: never exposed to the network.


def main() -> None:
    app = create_app()
    reset = "--reset" in sys.argv
    if reset or not Path(app.config["DATABASE"]).exists():
        with app.app_context():
            init_db()
            seed()
        print("Database ready with fictional demo data.")

    cert, key = ensure_local_cert(app.config["CERT_DIR"])
    print(f"eXamina running on https://localhost:{PORT}")
    app.run(host=HOST, port=PORT, ssl_context=(cert, key), debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
