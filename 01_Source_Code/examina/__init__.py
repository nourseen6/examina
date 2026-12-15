"""eXamina: secure online examinations.

create_app() builds the Flask application. Every request goes:
browser -> Flask route -> validation -> database (parameterized SQL) -> template.
"""
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask

from . import auth, db, errors
from .config import build_config

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(testing: bool = False, instance_path: Path | None = None) -> Flask:
    instance_path = Path(instance_path or PROJECT_ROOT / "instance")
    app = Flask(__name__, instance_path=str(instance_path), instance_relative_config=False)
    app.config.update(build_config(instance_path, testing=testing))

    _configure_logging(app)
    db.init_app(app)
    errors.init_app(app)

    # Lecture 6: who is this browser? Checked on every request, before any page runs.
    app.before_request(auth.load_session)
    app.after_request(auth.update_cookie)
    auth.limiter.init_app(app)

    from .routes.auth import bp as auth_bp
    from .routes.dashboard import bp as dashboard_bp
    from .routes.public import bp as public_bp
    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    return app


def _configure_logging(app: Flask) -> None:
    """Full error details go to a server-side file, never to the browser."""
    handler = RotatingFileHandler(app.config["LOG_FILE"], maxBytes=1_000_000, backupCount=3,
                                  encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.setLevel(logging.INFO)
    app.logger.handlers.clear()
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)
