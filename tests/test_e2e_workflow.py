"""End-to-end workflow tests.

These drive the application exactly as browsers would: real HTML pages are
fetched, CSRF tokens are scraped from the forms and submitted back, and three
separate clients act as student, admin and staff. CSRF protection is ON.
They prove the complete case lifecycle works across roles and that the
security controls hold throughout.
"""
import re

import pytest

from app import create_app
from app.audit import verify_chain
from app.extensions import db as _db
from app.models import AuditLog, SupportCase, User
from app.security import hash_password

PASSWORD = "EndToEnd2026pass"
TOKEN_RE = re.compile(rb'name="csrf_token" type="hidden" value="([^"]+)"|name="csrf_token" value="([^"]+)"')


@pytest.fixture()
def e2e_app():
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    from tests.conftest import FreshUserClient
    app.test_client_class = FreshUserClient
    with app.app_context():
        yield app
        _db.session.remove()
        _db.drop_all()


def csrf_token(client, url):
    page = client.get(url).data
    match = TOKEN_RE.search(page)
    assert match, f"no CSRF token on {url}"
    return (match.group(1) or match.group(2)).decode()


def submit(client, form_url, post_url=None, **data):
    data["csrf_token"] = csrf_token(client, form_url)
    return client.post(post_url or form_url, data=data, follow_redirects=True)


def test_full_case_lifecycle(e2e_app):
    db = _db
    admin = User(name="Ada Admin", email="ada@uni.ac.uk", role="admin", password_hash=hash_password(PASSWORD))
    staff = User(name="Sam Staff", email="sam@uni.ac.uk", role="staff", password_hash=hash_password(PASSWORD))
    db.session.add_all([admin, staff])
    db.session.commit()

    student_c, admin_c, staff_c = (e2e_app.test_client() for _ in range(3))

    # 1. Student registers and logs in
    r = submit(student_c, "/auth/register", student_id="S9900001", name="Lee Student",
               email="lee@uni.ac.uk", course="BA History", password=PASSWORD, confirm=PASSWORD)
    assert b"Account created" in r.data
    r = submit(student_c, "/auth/login", email="lee@uni.ac.uk", password=PASSWORD)
    assert b"My support requests" in r.data

    # 2. Student submits a request
    r = submit(student_c, "/student/cases/new", category="Disability", title="Exam arrangements",
               description="I have dyslexia and need extra time in my exams this semester.")
    assert b"has been submitted" in r.data
    case = SupportCase.query.one()

    # 3. Admin assigns it to staff
    submit(admin_c, "/auth/login", email="ada@uni.ac.uk", password=PASSWORD)
    r = submit(admin_c, f"/admin/cases/{case.id}", f"/admin/cases/{case.id}/assign", staff_id=staff.id)
    assert b"Case assigned to Sam Staff" in r.data

    # 4. Staff works the case: status, internal note, message to student
    submit(staff_c, "/auth/login", email="sam@uni.ac.uk", password=PASSWORD)
    detail = f"/staff/cases/{case.id}"
    submit(staff_c, detail, f"{detail}/status", status="In Progress")
    submit(staff_c, detail, f"{detail}/notes", body="Check evidence from disability service.")
    submit(staff_c, detail, f"{detail}/messages", body="Please confirm which exams are affected.")
    r = submit(staff_c, detail, f"{detail}/status", status="Awaiting Student")
    assert b"Status changed to Awaiting Student" in r.data

    # 5. Student sees the message but NOT the internal note, and replies
    page = student_c.get(f"/student/cases/{case.id}").data
    assert b"Please confirm which exams are affected." in page
    assert b"Check evidence from disability service." not in page
    submit(student_c, f"/student/cases/{case.id}", f"/student/cases/{case.id}/messages",
           body="All three of my January exams.")
    db.session.refresh(case)
    assert case.status == "In Progress"  # reply returned it to staff

    # 6. Staff closes; admin archives
    submit(staff_c, detail, f"{detail}/status", status="Closed")
    submit(admin_c, f"/admin/cases/{case.id}", f"/admin/cases/{case.id}/archive")
    db.session.refresh(case)
    assert case.status == "Closed" and case.archived

    # 7. Archived case disappears for student and staff
    assert student_c.get(f"/student/cases/{case.id}").status_code == 404
    assert staff_c.get(detail).status_code == 404

    # 8. Every step is in an intact audit trail
    actions = [a for (a,) in db.session.query(AuditLog.action).order_by(AuditLog.id)]
    for expected in ("auth.register", "case.created", "case.assigned", "case.note_added",
                     "case.message_added", "case.status_changed", "case.archived"):
        assert expected in actions
    assert verify_chain() == (True, None)


def test_attacker_journey_is_blocked(e2e_app):
    """A logged-in student tries the common attacks end to end."""
    db = _db
    victim = User(name="Vic Tim", email="vic@uni.ac.uk", role="student", student_id="S9900002",
                  course="BSc", password_hash=hash_password(PASSWORD))
    db.session.add(victim)
    db.session.commit()
    victim_case = SupportCase(student_user_id=victim.id, category="Financial", title="Debt",
                              description="Private details about my debts and family situation.")
    db.session.add(victim_case)
    db.session.commit()

    attacker = e2e_app.test_client()
    submit(attacker, "/auth/register", student_id="S6666666", name="Mal Lory",
           email="mal@uni.ac.uk", course="BSc", password=PASSWORD, confirm=PASSWORD)
    submit(attacker, "/auth/login", email="mal@uni.ac.uk", password=PASSWORD)

    # IDOR
    assert attacker.get(f"/student/cases/{victim_case.id}").status_code == 404
    # Privilege escalation
    assert attacker.get("/admin/users").status_code == 403
    assert attacker.get(f"/staff/cases/{victim_case.id}").status_code == 403
    # CSRF: a POST without a valid token is refused
    r = attacker.post("/student/cases/new", data={"category": "Other", "title": "No token",
                                                 "description": "This request has no CSRF token at all."})
    assert r.status_code == 400
    # Stored XSS is escaped when rendered
    r = submit(attacker, "/student/cases/new", category="Other", title="<img src=x onerror=alert(1)>",
               description="<script>document.location='http://evil'</script> test payload")
    assert b"<script>document.location" not in r.data
    assert b"&lt;img src=x" in r.data
