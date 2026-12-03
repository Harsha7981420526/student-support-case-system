"""Shared pytest fixtures: a fresh in-memory app and databases per test."""
import pytest
from flask import g
from flask.testing import FlaskClient

from app import create_app
from app.extensions import db as _db
from app.models import User
from app.security import hash_password

DEFAULT_PASSWORD = "CorrectHorse42battery"


class FreshUserClient(FlaskClient):
    """Test client that forgets the cached user between requests.

    The fixtures keep one app context open for the whole test, and Flask
    reuses it for every request, so Flask-Login's per-request user cache
    (g._login_user) and Flask-WTF's CSRF token cache (g.csrf_token) would
    leak between requests. Real requests each get a fresh context, so we
    clear these caches to behave like production.
    """

    def open(self, *args, **kwargs):
        g.pop("_login_user", None)
        g.pop("csrf_token", None)
        return super().open(*args, **kwargs)


@pytest.fixture()
def app():
    app = create_app("testing")
    app.test_client_class = FreshUserClient
    with app.app_context():
        yield app
        _db.session.remove()
        _db.drop_all()


@pytest.fixture()
def db(app):
    return _db


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def make_user(db):
    """Factory creating users of any role."""
    counter = {"n": 0}

    def _make(role="student", email=None, password=DEFAULT_PASSWORD, active=True, name=None):
        counter["n"] += 1
        n = counter["n"]
        user = User(
            name=name or f"{role.title()} User{n}",
            email=email or f"{role}{n}@example.ac.uk",
            role=role,
            student_id=f"S{n:07d}" if role == "student" else None,
            course="BSc Computing" if role == "student" else None,
            password_hash=hash_password(password),
            active=active,
        )
        db.session.add(user)
        db.session.commit()
        return user

    return _make


def login(client, email, password=DEFAULT_PASSWORD):
    return client.post("/auth/login", data={"email": email, "password": password})


@pytest.fixture()
def login_as(client, make_user):
    """Create a user of the given role and log the test client in as them."""
    def _login_as(role="student", **kwargs):
        user = make_user(role, **kwargs)
        response = login(client, user.email)
        assert response.status_code == 302, "login should redirect on success"
        return user

    return _login_as
