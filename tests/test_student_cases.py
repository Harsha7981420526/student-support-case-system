"""Integration tests for student case operations (FR-S3..S6; SR5, SR6, SR9;
threats T-I1, T-T3)."""
from app.audit import verify_chain
from app.models import AuditLog, CaseMessage, InternalNote, SupportCase
from app.services import create_case

NEW_CASE = {"category": "Wellbeing", "title": "Struggling with stress",
            "description": "I have been finding it very hard to cope with deadlines this term."}


def test_student_can_create_case(client, login_as, db):
    student = login_as("student")
    response = client.post("/student/cases/new", data=NEW_CASE)
    assert response.status_code == 302
    case = SupportCase.query.one()
    assert case.student_user_id == student.id
    assert case.status == "New"
    assert case.reference.startswith("SR-")
    assert AuditLog.query.filter_by(action="case.created").count() == 1


def test_invalid_category_rejected(client, login_as, db):
    login_as("student")
    client.post("/student/cases/new", data={**NEW_CASE, "category": "HackerCategory"})
    assert SupportCase.query.count() == 0


def test_too_short_description_rejected(client, login_as, db):
    login_as("student")
    client.post("/student/cases/new", data={**NEW_CASE, "description": "help"})
    assert SupportCase.query.count() == 0


def test_dashboard_lists_only_own_cases(client, login_as, make_user):
    other = make_user("student")
    create_case(other, "Financial", "Other student's case", "Private financial difficulty details here")
    login_as("student")
    client.post("/student/cases/new", data=NEW_CASE)
    page = client.get("/student/").data
    assert b"Struggling with stress" in page
    assert b"Other student" not in page


def test_student_cannot_view_another_students_case(client, login_as, make_user):
    """IDOR: changing the ID in the URL must not reveal another case (T-I1)."""
    other = make_user("student")
    case = create_case(other, "Disability", "Exam adjustments", "Confidential disability information here")
    login_as("student")
    for url in (f"/student/cases/{case.id}", f"/student/cases/{case.id}/edit"):
        response = client.get(url)
        assert response.status_code == 404
        assert b"Confidential disability" not in response.data
    response = client.post(f"/student/cases/{case.id}/messages", data={"body": "injected"})
    assert response.status_code == 404
    assert CaseMessage.query.count() == 0


def test_student_never_sees_internal_notes(client, login_as, db):
    """SR6 / T-I2: staff-only notes must not appear in the student view."""
    student = login_as("student")
    case = create_case(student, "Academic", "Extension request", "I need an extension for my essay due to illness.")
    db.session.add(InternalNote(case_id=case.id, author_user_id=999, body="STAFF-ONLY-SECRET-NOTE"))
    db.session.commit()
    page = client.get(f"/student/cases/{case.id}").data
    assert b"STAFF-ONLY-SECRET-NOTE" not in page
    assert b"Internal notes" not in page


def test_student_can_edit_only_while_new(client, login_as, db):
    student = login_as("student")
    case = create_case(student, "Academic", "Original title", "Original description of the problem.")
    client.post(f"/student/cases/{case.id}/edit",
                data={"title": "Updated title", "description": "Updated description of the problem."})
    db.session.refresh(case)
    assert case.title == "Updated title"

    case.status = "In Progress"
    db.session.commit()
    client.post(f"/student/cases/{case.id}/edit",
                data={"title": "Sneaky change", "description": "Changed after staff started work."})
    db.session.refresh(case)
    assert case.title == "Updated title"


def test_student_reply_moves_awaiting_case_to_in_progress(client, login_as, db):
    student = login_as("student")
    case = create_case(student, "Accommodation", "Heating broken", "The heating in my flat has been broken for a week.")
    case.status = "Awaiting Student"
    db.session.commit()
    client.post(f"/student/cases/{case.id}/messages", data={"body": "Here is the information you asked for."})
    db.session.refresh(case)
    assert case.status == "In Progress"
    assert case.messages[0].body == "Here is the information you asked for."
    assert verify_chain()[0]


def test_cannot_message_closed_case(client, login_as, db):
    student = login_as("student")
    case = create_case(student, "Other", "Question", "A general question about support services.")
    case.status = "Closed"
    db.session.commit()
    assert client.post(f"/student/cases/{case.id}/messages", data={"body": "hi"}).status_code == 400


def test_html_in_description_is_escaped(client, login_as, db):
    """Stored XSS attempt is rendered as text, not executed (T-I4)."""
    student = login_as("student")
    case = create_case(student, "Other", "XSS test", "<script>alert('xss')</script> please help me")
    page = client.get(f"/student/cases/{case.id}").data
    assert b"<script>alert" not in page
    assert b"&lt;script&gt;" in page


def test_staff_and_admin_cannot_use_student_pages(client, login_as):
    login_as("staff")
    assert client.get("/student/").status_code == 403
    assert client.get("/student/cases/new").status_code == 403
