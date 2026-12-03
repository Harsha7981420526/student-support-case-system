"""Integration tests for registration, login, lockout and sessions
(SR1, SR4, SR12; threats T-S1, T-S3, T-S4, T-E3, T-I6)."""
from datetime import datetime, timedelta, timezone

from app.audit import verify_chain
from app.models import AuditLog, User

from .conftest import DEFAULT_PASSWORD, login

REGISTRATION = {
    "student_id": "S1234567", "name": "Jane Doe", "email": "Jane.Doe@example.ac.uk",
    "course": "BSc Psychology", "password": DEFAULT_PASSWORD, "confirm": DEFAULT_PASSWORD,
}


def test_student_can_register_and_password_is_hashed(client, db):
    response = client.post("/auth/register", data=REGISTRATION)
    assert response.status_code == 302
    user = User.query.filter_by(email="jane.doe@example.ac.uk").one()
    assert user.role == "student"
    assert user.password_hash != DEFAULT_PASSWORD


def test_registration_cannot_create_admin(client, db):
    # An attacker adds a "role" field to the POST body (T-S4).
    client.post("/auth/register", data={**REGISTRATION, "role": "admin"})
    assert User.query.one().role == "student"


def test_duplicate_registration_rejected(client, db):
    client.post("/auth/register", data=REGISTRATION)
    client.post("/auth/register", data={**REGISTRATION, "student_id": "S7654321"})
    assert User.query.count() == 1


def test_weak_password_rejected_on_registration(client, db):
    data = {**REGISTRATION, "password": "weak", "confirm": "weak"}
    response = client.post("/auth/register", data=data)
    assert response.status_code == 200
    assert User.query.count() == 0


def test_email_domain_restriction(app, client, db):
    app.config["STUDENT_EMAIL_DOMAIN"] = "leedstrinity.ac.uk"
    client.post("/auth/register", data=REGISTRATION)
    assert User.query.count() == 0


def test_login_success_redirects_to_role_dashboard(client, make_user):
    for role, path in [("student", "/student/"), ("staff", "/staff/"), ("admin", "/admin/")]:
        user = make_user(role)
        response = login(client, user.email)
        assert response.headers["Location"].endswith(path)
        client.post("/auth/logout")


def test_wrong_password_and_unknown_user_give_same_message(client, make_user):
    user = make_user("student")
    wrong = login(client, user.email, "WrongPassword999")
    unknown = login(client, "nobody@example.ac.uk", "WrongPassword999")
    assert wrong.status_code == unknown.status_code == 401
    assert b"Invalid email or password" in wrong.data
    assert b"Invalid email or password" in unknown.data


def test_account_locks_after_five_failures(client, make_user, db):
    user = make_user("student")
    for _ in range(5):
        login(client, user.email, "WrongPassword999")
    db.session.refresh(user)
    assert user.locked_until is not None
    # Even the correct password is refused while locked (T-S1).
    assert login(client, user.email).status_code == 401
    assert AuditLog.query.filter_by(action="auth.account_locked").count() == 1


def test_lock_expires(client, make_user, db):
    user = make_user("student")
    user.locked_until = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.session.commit()
    assert login(client, user.email).status_code == 302


def test_deactivated_user_cannot_log_in(client, make_user):
    user = make_user("staff", active=False)
    assert login(client, user.email).status_code == 401


def test_protected_page_requires_login(client):
    response = client.get("/student/")
    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]


def test_logout_invalidates_session(client, login_as):
    login_as("student")
    assert client.get("/student/").status_code == 200
    client.post("/auth/logout")
    assert client.get("/student/").status_code == 302


def test_old_session_rejected_after_logout_elsewhere(app, login_as, db):
    """A copied session cookie stops working once the user logs out (T-E3)."""
    other_device = app.test_client()
    user = login_as("student")
    login(other_device, user.email)
    assert other_device.get("/student/").status_code == 200

    user.session_version += 1  # what logout / password change / deactivation does
    db.session.commit()
    assert other_device.get("/student/").status_code == 302


def test_logout_requires_post(client, login_as):
    login_as("student")
    assert client.get("/auth/logout").status_code == 405


def test_open_redirect_blocked(client, make_user):
    user = make_user("student")
    response = client.post("/auth/login?next=https://evil.example.com/",
                           data={"email": user.email, "password": DEFAULT_PASSWORD})
    assert "evil.example.com" not in response.headers["Location"]


def test_change_password(client, login_as, db):
    user = login_as("student")
    response = client.post("/auth/change-password", data={
        "current_password": DEFAULT_PASSWORD, "new_password": "BrandNewPass2026x",
        "confirm": "BrandNewPass2026x"})
    assert response.status_code == 302
    client.post("/auth/logout")
    assert login(client, user.email, DEFAULT_PASSWORD).status_code == 401
    assert login(client, user.email, "BrandNewPass2026x").status_code == 302


def test_auth_events_are_audited(client, make_user):
    user = make_user("student")
    login(client, user.email, "WrongPassword999")
    login(client, user.email)
    actions = [e.action for e in AuditLog.query.order_by(AuditLog.id)]
    assert actions == ["auth.login_failed", "auth.login"]
    assert verify_chain()[0]


def test_session_cleared_on_login(client, make_user):
    """Data planted in a pre-login session does not survive login (T-S3)."""
    user = make_user("student")
    with client.session_transaction() as sess:
        sess["planted_by_attacker"] = "fixation"
    login(client, user.email)
    with client.session_transaction() as sess:
        assert "planted_by_attacker" not in sess
        assert sess.permanent is True  # idle timeout applies
