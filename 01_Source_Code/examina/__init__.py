"""eXamina: secure online examinations.

create_app() builds the Flask application. Every request goes:
browser -> Flask route -> validation -> database (parameterized SQL) -> template.
"""
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask
from werkzeug.routing import IntegerConverter


class BoundedIntConverter(IntegerConverter):
    """Lecture 4: every <int:...> in a URL must fit SQLite's integer. Werkzeug's
    default accepts any number of digits, and 10**22 crashed the query with a 500
    (finding R2, found by the fuzzer). Out-of-range IDs are now a plain 404."""

    def __init__(self, url_map, *args, **kwargs):
        kwargs.setdefault("min", 1)
        kwargs.setdefault("max", 2**31 - 1)
        super().__init__(url_map, *args, **kwargs)

from . import auth, db, errors, exams, web_security
from .config import build_config

PROJECT_ROOT = Path(__file__).resolve().parent.parent

def create_app(testing: bool = False, instance_path: Path | None = None, lab: bool = False) -> Flask:
    instance_path = Path(instance_path or PROJECT_ROOT / "instance")
    app = Flask(__name__, instance_path=str(instance_path), instance_relative_config=False)
    app.config.update(build_config(instance_path, testing=testing))
    app.url_map.converters["int"] = BoundedIntConverter

    _configure_logging(app)
    db.init_app(app)
    errors.init_app(app)

    # Lecture 6: who is this browser? Checked on every request, before any page runs.
    app.before_request(auth.load_session)
    app.after_request(auth.update_cookie)
    auth.limiter.init_app(app)
    # Lecture 8: CSRF tokens and security headers (after the session is known).
    web_security.init_app(app)

    from .routes.admin import bp as admin_bp
    from .routes.auth import bp as auth_bp
    from .routes.dashboard import bp as dashboard_bp
    from .routes.exam import bp as exam_bp
    from .routes.instructor import bp as instructor_bp
    from .routes.public import bp as public_bp
    for blueprint in (public_bp, auth_bp, dashboard_bp, instructor_bp, exam_bp, admin_bp):
        app.register_blueprint(blueprint)

    # Times are stored in UTC and shown in Cairo time.
    app.add_template_filter(exams.show_local, "local")
    app.add_template_filter(lambda utc: max(0, int((exams.parse_utc(utc) - exams.utc_now()).total_seconds())),
                            "seconds_until")

    # The Security Lab is intentionally vulnerable: registered only when asked for.
    app.config["LAB_ENABLED"] = lab
    if lab:
        from . import lab as security_lab
        security_lab.init_app(app)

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
