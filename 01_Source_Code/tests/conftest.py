import hashlib
import secrets

import pytest
from flask import Flask
from flask.testing import FlaskClient

from examina import web_security


class CsrfAwareClient(FlaskClient):
    """Behaves like a real browser page: every POST carries the CSRF token the
    page would have contained. Tests that attack CSRF pass csrf=False."""

    def open(self, *args, csrf=True, **kwargs):
        method = (kwargs.get("method") or "GET").upper()
        if csrf and method in web_security.UNSAFE_METHODS:
            seed_cookie = self.get_cookie(web_security.CSRF_COOKIE)
            if seed_cookie is None:
                seed = secrets.token_urlsafe(32)
                self.set_cookie(web_security.CSRF_COOKIE, seed)
            else:
                seed = seed_cookie.value
            session = self.get_cookie(self.application.config["AUTH_COOKIE_NAME"])
            session_hash = hashlib.sha256(session.value.encode()).hexdigest() if session else None
            with self.application.app_context():
                from examina.db import get_db
                # Like the server: a cookie for a session that no longer exists counts as none.
                if session_hash and not get_db().execute("SELECT 1 FROM sessions WHERE token_hash = ?",
                                                         (session_hash,)).fetchone():
                    session_hash = None
                token = web_security.token_for(seed, session_hash)
            headers = dict(kwargs.pop("headers", None) or {})
            headers.setdefault(web_security.CSRF_HEADER, token)
            kwargs["headers"] = headers
        return super().open(*args, **kwargs)


@pytest.fixture(autouse=True)
def _csrf_aware_clients(monkeypatch):
    monkeypatch.setattr(Flask, "test_client_class", CsrfAwareClient)

from examina import create_app
from examina.db import init_db
from examina.seed import seed

# A fresh random password for every test run: nothing to hard-code, nothing to leak.
TEST_PASSWORD = "Test-" + secrets.token_urlsafe(12)


@pytest.fixture()
def app(tmp_path):
    app = create_app(testing=True, instance_path=tmp_path / "instance")

    # Test-only routes, registered only inside the test suite.
    @app.get("/_test/crash")
    def _crash():
        return 1 / 0  # Simulates an unexpected bug.

    @app.post("/_test/echo")
    def _echo():
        from flask import request
        return str(len(request.get_data()))

    with app.app_context():
        init_db()
        seed(TEST_PASSWORD)
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def db(app):
    from examina.db import get_db
    with app.app_context():
        yield get_db()
