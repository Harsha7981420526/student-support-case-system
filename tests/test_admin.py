"""Integration tests for admin features (FR-A1..A6; SR5, SR12, SR13, SR16;
threats T-E1, T-E3, T-E4, T-D4)."""
from app.audit import verify_chain
from app.models import AuditLog, CaseMessage, InternalNote, SupportCase, User
from app.services import create_case

from .conftest import login


def _student_case(make_user):
    student = make_user("student")
    return create_case(student, "Academic", "Mitigating circumstances", "I was ill during my exams and need advice.")


def test_admin_dashboard_and_pages_load(client, login_as, make_user):
    login_as("admin")
    _student_case(make_user)
    for url in ("/admin/", "/admin/cases", "/admin/users", "/admin/audit", "/admin/users/new"):
        assert client.get(url).status_code == 200, url


def test_students_cannot_reach_admin_routes(client, login_as, make_user):
    login_as("student")
    case = _student_case(make_user)
    assert client.get("/admin/").status_code == 403
    assert client.post(f"/admin/cases/{case.id}/archive").status_code == 403
    assert client.post("/admin/users/new", data={"name": "Evil", "email": "e@x.ac.uk",
                                                 "role": "admin", "password": "Password123456x"}).status_code == 403
    assert User.query.filter_by(email="e@x.ac.uk").count() == 0


def test_admin_assigns_case_to_staff(client, login_as, make_user, db):
    login_as("admin")
    staff = make_user("staff")
    case = _student_case(make_user)
    client.post(f"/admin/cases/{case.id}/assign", data={"staff_id": staff.id})
    db.session.refresh(case)
    assert case.assigned_staff_id == staff.id
    assert AuditLog.query.filter_by(action="case.assigned").count() == 1


def test_cannot_assign_to_non_staff_or_inactive(client, login_as, make_user, db):
    login_as("admin")
    student = make_user("student")
    inactive = make_user("staff", active=False)
    case = _student_case(make_user)
    for user_id in (student.id, inactive.id, 9999):
        client.post(f"/admin/cases/{case.id}/assign", data={"staff_id": user_id})
    db.session.refresh(case)
    assert case.assigned_staff_id is None


def test_admin_unassigned_filter(client, login_as, make_user, db):
    login_as("admin")
    staff = make_user("staff")
    assigned = _student_case(make_user)
    assigned.assigned_staff_id = staff.id
    unassigned = _student_case(make_user)
    db.session.commit()
    page = client.get("/admin/cases?assignee=none").data
    assert unassigned.reference.encode() in page
    assert assigned.reference.encode() not in page


def test_archive_then_delete_permanently(client, login_as, make_user, db):
    login_as("admin")
    case = _student_case(make_user)
    db.session.add(InternalNote(case_id=case.id, author_user_id=1, body="note"))
    db.session.add(CaseMessage(case_id=case.id, author_user_id=1, body="msg"))
    db.session.commit()
    case_id, reference = case.id, case.reference

    # Deleting a live case is refused (SR16 / T-D4)
    assert client.post(f"/admin/cases/{case_id}/delete").status_code == 400

    client.post(f"/admin/cases/{case_id}/archive")
    assert db.session.get(SupportCase, case_id).archived is True
    client.post(f"/admin/cases/{case_id}/delete")
    assert db.session.get(SupportCase, case_id) is None
    assert InternalNote.query.count() == 0 and CaseMessage.query.count() == 0

    entry = AuditLog.query.filter_by(action="case.deleted_permanently").one()
    assert entry.target_id == reference
    assert verify_chain()[0]


def test_archived_case_hidden_from_student_and_staff(app, client, login_as, make_user, db):
    login_as("admin")
    staff = make_user("staff")
    case = _student_case(make_user)
    case.assigned_staff_id = staff.id
    db.session.commit()
    client.post(f"/admin/cases/{case.id}/archive")

    staff_client = app.test_client()
    login(staff_client, staff.email)
    assert staff_client.get(f"/staff/cases/{case.id}").status_code == 404

    client.post(f"/admin/cases/{case.id}/restore")
    assert staff_client.get(f"/staff/cases/{case.id}").status_code == 200


def test_admin_creates_staff_account(client, login_as, db):
    login_as("admin")
    client.post("/admin/users/new", data={"name": "Sam Adviser", "email": "sam@example.ac.uk",
                                          "role": "staff", "password": "AdviserPass2026x"})
    user = User.query.filter_by(email="sam@example.ac.uk").one()
    assert user.role == "staff"
    assert login(client.application.test_client(), "sam@example.ac.uk", "AdviserPass2026x").status_code == 302


def test_role_change_signs_user_out(app, client, login_as, make_user, db):
    """Demoting a user must take effect immediately (T-E3)."""
    login_as("admin")
    other_admin = make_user("admin")
    other_client = app.test_client()
    login(other_client, other_admin.email)
    assert other_client.get("/admin/").status_code == 200

    client.post(f"/admin/users/{other_admin.id}", data={"role": "staff", "active": "y"})
    db.session.refresh(other_admin)
    assert other_admin.role == "staff"
    assert other_client.get("/admin/").status_code == 302  # old session rejected


def test_deactivation_blocks_user(app, client, login_as, make_user, db):
    login_as("admin")
    staff = make_user("staff")
    client.post(f"/admin/users/{staff.id}", data={"role": "staff"})  # active unchecked
    db.session.refresh(staff)
    assert staff.active is False
    assert login(app.test_client(), staff.email).status_code == 401


def test_admin_cannot_demote_or_deactivate_self(client, login_as, db):
    admin = login_as("admin")
    client.post(f"/admin/users/{admin.id}", data={"role": "staff", "active": "y"})
    client.post(f"/admin/users/{admin.id}", data={"role": "admin"})
    db.session.refresh(admin)
    assert admin.role == "admin" and admin.active is True


def test_admin_unlocks_account(client, login_as, make_user, db):
    login_as("admin")
    student = make_user("student")
    for _ in range(5):
        login(client.application.test_client(), student.email, "WrongPassword999")
    db.session.refresh(student)
    assert student.locked_until is not None
    client.post(f"/admin/users/{student.id}/unlock")
    db.session.refresh(student)
    assert student.locked_until is None


def test_audit_page_reports_tampering(client, login_as, db):
    login_as("admin")
    entry = AuditLog.query.first()  # the admin's login event
    entry.details = "tampered"
    db.session.commit()
    page = client.get("/admin/audit").data
    assert b"Integrity check FAILED" in page
