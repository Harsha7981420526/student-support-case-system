"""Integration tests for staff case management (FR-ST1..ST4; SR5, SR6; T-E2, T-T3)."""
from app.models import AuditLog, SupportCase
from app.services import create_case

from .conftest import login


def _case_for(make_user, staff=None, db=None):
    student = make_user("student")
    case = create_case(student, "Financial", "Hardship fund", "I cannot afford my rent this month and need advice.")
    if staff is not None:
        case.assigned_staff_id = staff.id
        db.session.commit()
    return case


def test_staff_dashboard_shows_only_assigned_cases(client, login_as, make_user, db):
    staff = login_as("staff")
    mine = _case_for(make_user, staff, db)
    other_staff = make_user("staff")
    _case_for(make_user, other_staff, db)
    page = client.get("/staff/").data
    assert mine.reference.encode() in page
    assert page.count(b"SR-") == 1


def test_staff_cannot_open_unassigned_case(client, login_as, make_user, db):
    login_as("staff")
    case = _case_for(make_user)  # not assigned to anyone
    assert client.get(f"/staff/cases/{case.id}").status_code == 404
    assert client.post(f"/staff/cases/{case.id}/notes", data={"body": "x"}).status_code == 404
    assert client.post(f"/staff/cases/{case.id}/status", data={"status": "Closed"}).status_code == 404


def test_staff_can_add_internal_note_which_is_encrypted(client, login_as, make_user, db):
    staff = login_as("staff")
    case = _case_for(make_user, staff, db)
    client.post(f"/staff/cases/{case.id}/notes", data={"body": "Referred to hardship fund team."})
    assert case.internal_notes[0].body == "Referred to hardship fund team."
    raw = db.session.execute(db.text("SELECT body FROM internal_notes")).scalar_one()
    assert "hardship" not in raw
    assert b"Referred to hardship fund team." in client.get(f"/staff/cases/{case.id}").data


def test_staff_status_follows_lifecycle(client, login_as, make_user, db):
    staff = login_as("staff")
    case = _case_for(make_user, staff, db)
    client.post(f"/staff/cases/{case.id}/status", data={"status": "Awaiting Student"})
    db.session.refresh(case)
    assert case.status == "New"  # New -> Awaiting Student is not allowed

    client.post(f"/staff/cases/{case.id}/status", data={"status": "In Progress"})
    db.session.refresh(case)
    assert case.status == "In Progress"
    entry = AuditLog.query.filter_by(action="case.status_changed").one()
    assert entry.details == "New -> In Progress"
    assert entry.actor_user_id == staff.id


def test_invalid_status_value_rejected(client, login_as, make_user, db):
    staff = login_as("staff")
    case = _case_for(make_user, staff, db)
    client.post(f"/staff/cases/{case.id}/status", data={"status": "Deleted"})
    db.session.refresh(case)
    assert case.status == "New"


def test_staff_message_visible_to_student(client, app, login_as, make_user, db):
    staff = login_as("staff")
    case = _case_for(make_user, staff, db)
    client.post(f"/staff/cases/{case.id}/messages", data={"body": "Please send your tenancy agreement."})
    assert db.session.get(SupportCase, case.id).messages[0].author_user_id == staff.id

    student_client = app.test_client()
    student = db.session.get(type(staff), case.student_user_id)
    login(student_client, student.email)
    assert b"Please send your tenancy agreement." in student_client.get(f"/student/cases/{case.id}").data


def test_staff_cannot_access_admin_pages(client, login_as):
    login_as("staff")
    for url in ("/admin/", "/admin/users", "/admin/audit", "/admin/cases"):
        assert client.get(url).status_code == 403
