"""Tests for cross-cutting security controls (SR11, SR14, SR15, SR17;
threats T-T2, T-I4, T-I5, T-D1, T-D2)."""
import pytest

from app import create_app
from app.config import ProductionConfig
from app.extensions import db as _db
from app.models import SupportCase

from .conftest import DEFAULT_PASSWORD


def test_security_headers_present(client):
    response = client.get("/auth/login")
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"


def test_session_cookie_flags(client, make_user):
    user = make_user("student")
    response = client.post("/auth/login", data={"email": user.email, "password": DEFAULT_PASSWORD})
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_custom_404_does_not_leak_details(client):
    response = client.get("/no/such/page")
    assert response.status_code == 404
    assert b"Page not found" in response.data
    assert b"Traceback" not in response.data and b"werkzeug" not in response.data.lower()


def test_oversized_request_rejected(client, login_as):
    login_as("student")
    response = client.post("/student/cases/new", data={"category": "Other", "title": "Big",
                                                       "description": "x" * (2 * 1024 * 1024)})
    assert response.status_code == 413
    assert SupportCase.query.count() == 0


def test_sql_injection_in_login_is_harmless(client, make_user):
    make_user("student")
    response = client.post("/auth/login", data={"email": "' OR '1'='1' --@x.com", "password": "x' OR '1'='1"})
    assert response.status_code in (200, 401)
    assert b"Welcome back" not in response.data


def test_sql_injection_in_filters_is_ignored(client, login_as):
    login_as("admin")
    response = client.get("/admin/cases?status=New' OR 1=1--&assignee=1 OR 1=1")
    assert response.status_code == 200


@pytest.fixture()
def csrf_app():
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        yield app
        _db.session.remove()
        _db.drop_all()


def test_csrf_token_required(csrf_app):
    """A forged cross-site POST without a token is rejected (T-T2)."""
    client = csrf_app.test_client()
    response = client.post("/auth/register", data={
        "student_id": "S1234567", "name": "Jane Doe", "email": "jane@example.ac.uk",
        "course": "BSc", "password": DEFAULT_PASSWORD, "confirm": DEFAULT_PASSWORD})
    assert response.status_code == 400
    assert b"form expired or was invalid" in response.data


def test_forms_include_csrf_token(csrf_app):
    page = csrf_app.test_client().get("/auth/login").data
    assert b'name="csrf_token"' in page


def test_rate_limiting_on_login():
    app = create_app("testing")
    app.config["RATELIMIT_ENABLED"] = True
    from app.extensions import limiter
    limiter.init_app(app)
    with app.app_context():
        client = app.test_client()
        codes = [client.post("/auth/login", data={"email": "a@b.ac.uk", "password": "x"}).status_code
                 for _ in range(12)]
        _db.session.remove()
        _db.drop_all()
    assert 429 in codes


def test_production_refuses_placeholder_secrets(monkeypatch):
    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "change-me")
    monkeypatch.setattr(ProductionConfig, "ENCRYPTION_KEY", "change-me")
    with pytest.raises(RuntimeError):
        create_app("production")


def test_seed_demo_and_verify_audit_commands(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["seed-demo"])
    assert result.exit_code == 0, result.output
    assert "admin@demo.ac.uk" in result.output
    assert runner.invoke(args=["verify-audit"]).output.strip() == "Audit log intact."
    # Refuses to run twice on a populated database
    assert runner.invoke(args=["seed-demo"]).exit_code != 0
