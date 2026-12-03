"""Business logic shared by the role blueprints.

Centralising object-level authorisation here means every route uses the
same rules, so one forgotten check cannot open an IDOR hole (T-I1, T-E2).
"""
from flask import abort

from .audit import log_event
from .extensions import db
from .models import ALLOWED_TRANSITIONS, STATUSES, CaseMessage, InternalNote, SupportCase, User, utcnow


def get_case_for(user, case_id: int, include_archived: bool = False) -> SupportCase:
    """Return the case if `user` may access it, otherwise abort with 404.

    404 (not 403) is used so that a student probing IDs cannot even learn
    whether a case exists (T-I1).
    """
    case = db.session.get(SupportCase, case_id)
    if case is None:
        abort(404)
    if case.archived and not (user.role == "admin" and include_archived):
        abort(404)
    if user.role == "student" and case.student_user_id != user.id:
        abort(404)
    if user.role == "staff" and case.assigned_staff_id != user.id:
        abort(404)
    if user.role not in ("student", "staff", "admin"):
        abort(404)
    return case


def users_by_id(ids) -> dict[int, User]:
    """Fetch users from the separate users database for display purposes."""
    ids = {i for i in ids if i is not None}
    if not ids:
        return {}
    return {u.id: u for u in User.query.filter(User.id.in_(ids)).all()}


def create_case(student, category: str, title: str, description: str) -> SupportCase:
    case = SupportCase(student_user_id=student.id, category=category,
                       title=title, description=description)
    db.session.add(case)
    db.session.flush()
    case.reference = f"SR-{case.submitted_at:%Y}-{case.id:05d}"
    log_event("case.created", "case", case.reference, f"category={category}")
    db.session.commit()
    return case


def add_message(case: SupportCase, author, body: str) -> CaseMessage:
    message = CaseMessage(case_id=case.id, author_user_id=author.id, body=body)
    db.session.add(message)
    case.touch()
    log_event("case.message_added", "case", case.reference)
    return message


def add_internal_note(case: SupportCase, author, body: str) -> InternalNote:
    if author.role not in ("staff", "admin"):
        abort(403)  # defence in depth: routes already restrict this (SR6)
    note = InternalNote(case_id=case.id, author_user_id=author.id, body=body)
    db.session.add(note)
    case.touch()
    log_event("case.note_added", "case", case.reference)
    return note


def change_status(case: SupportCase, new_status: str) -> bool:
    """Apply a lifecycle transition; return False if it is not permitted (T-T3)."""
    if new_status not in STATUSES or new_status not in ALLOWED_TRANSITIONS[case.status]:
        return False
    old = case.status
    case.status = new_status
    case.touch()
    log_event("case.status_changed", "case", case.reference, f"{old} -> {new_status}")
    return True


def assign_case(case: SupportCase, staff_user) -> None:
    if staff_user is None or staff_user.role != "staff" or not staff_user.active:
        abort(400)
    case.assigned_staff_id = staff_user.id
    case.touch()
    log_event("case.assigned", "case", case.reference, f"staff_id={staff_user.id}")


def archive_case(case: SupportCase) -> None:
    case.archived = True
    case.archived_at = utcnow()
    log_event("case.archived", "case", case.reference)


def restore_case(case: SupportCase) -> None:
    case.archived = False
    case.archived_at = None
    log_event("case.restored", "case", case.reference)


def delete_case_permanently(case: SupportCase) -> None:
    """Erase an archived case (right to erasure). The audit log keeps only
    the fact that it was deleted, never its content (ER4)."""
    if not case.archived:
        abort(400)
    reference = case.reference
    db.session.delete(case)
    log_event("case.deleted_permanently", "case", reference)
