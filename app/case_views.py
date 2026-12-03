"""View logic shared by the staff and admin blueprints.

Staff and admins perform the same case-handling actions (messages, internal
notes, status changes); only *which* cases they may touch differs, and that
is enforced by services.get_case_for(). Sharing the code keeps the security
rules in one place.
"""
from flask import flash, redirect, render_template, url_for
from flask_login import current_user

from .extensions import db
from .forms import MessageForm, NoteForm, StatusForm
from .models import ALLOWED_TRANSITIONS, STATUSES
from .services import add_internal_note, add_message, change_status, get_case_for, users_by_id


def render_case(view: str, case, **extra):
    notes = case.internal_notes  # loaded only for staff/admin views (SR6)
    people = users_by_id([case.student_user_id, case.assigned_staff_id,
                          *(m.author_user_id for m in case.messages),
                          *(n.author_user_id for n in notes)])
    status_form = StatusForm(status=case.status)
    # Only offer the transitions that are actually permitted from here.
    allowed = ALLOWED_TRANSITIONS[case.status]
    status_form.status.choices = [s for s in STATUSES if s == case.status or s in allowed]
    return render_template("cases/detail.html", case=case, people=people, notes=notes,
                           message_form=MessageForm(), note_form=NoteForm(),
                           status_form=status_form, view=view, **extra)


def handle_message(view: str, case_id: int):
    case = get_case_for(current_user, case_id)
    form = MessageForm()
    if case.status == "Closed":
        flash("Re-open the case before messaging the student.", "warning")
    elif form.validate_on_submit():
        add_message(case, current_user, form.body.data.strip())
        db.session.commit()
        flash("Message sent to the student.", "success")
    else:
        flash("Message could not be sent.", "danger")
    return redirect(url_for(f"{view}.case_detail", case_id=case.id))


def handle_note(view: str, case_id: int):
    case = get_case_for(current_user, case_id)
    form = NoteForm()
    if form.validate_on_submit():
        add_internal_note(case, current_user, form.body.data.strip())
        db.session.commit()
        flash("Internal note added.", "success")
    else:
        flash("Note could not be added.", "danger")
    return redirect(url_for(f"{view}.case_detail", case_id=case.id))


def handle_status(view: str, case_id: int):
    case = get_case_for(current_user, case_id)
    form = StatusForm()
    if form.validate_on_submit() and change_status(case, form.status.data):
        db.session.commit()
        flash(f"Status changed to {case.status}.", "success")
    else:
        flash(f"A case cannot move from '{case.status}' to that status.", "danger")
    return redirect(url_for(f"{view}.case_detail", case_id=case.id))
