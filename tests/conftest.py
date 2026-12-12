import pytest

from examina import create_app
from examina.db import init_db
from examina.seed import seed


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
        seed()
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def db(app):
    from examina.db import get_db
    with app.app_context():
        yield get_db()
