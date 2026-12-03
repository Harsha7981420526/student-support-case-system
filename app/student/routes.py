"""Student routes: students can only ever see their own cases (SR5) and
never see internal staff notes (SR6)."""
from flask import abort, flash, redirect, render_template, url_for
from flask_login import current_user

from ..audit import log_event
from ..extensions import db
from ..forms import CaseForm, EditCaseForm, MessageForm
from ..models import STATUS_AWAITING, STATUS_CLOSED, STATUS_IN_PROGRESS, STATUS_NEW, SupportCase
from ..security import role_required
from ..services import add_message, create_case, get_case_for, users_by_id
from . import bp


@bp.route("/")
@role_required("student")
def dashboard():
    cases = (SupportCase.query
             .filter_by(student_user_id=current_user.id, archived=False)
             .order_by(SupportCase.updated_at.desc()).all())
    staff = users_by_id(c.assigned_staff_id for c in cases)
    return render_template("student/dashboard.html", cases=cases, staff=staff)


@bp.route("/cases/new", methods=["GET", "POST"])
@role_required("student")
def new_case():
    form = CaseForm()
    if form.validate_on_submit():
        case = create_case(current_user, form.category.data,
                           form.title.data.strip(), form.description.data.strip())
        flash(f"Your request {case.reference} has been submitted.", "success")
        return redirect(url_for("student.case_detail", case_id=case.id))
    return render_template("student/new_case.html", form=form)


@bp.route("/cases/<int:case_id>")
@role_required("student")
def case_detail(case_id):
    case = get_case_for(current_user, case_id)
    people = users_by_id([case.assigned_staff_id, *(m.author_user_id for m in case.messages)])
    # Internal notes are deliberately NOT passed to the template (SR6).
    return render_template("cases/detail.html", case=case, people=people,
                           message_form=MessageForm(), view="student")


@bp.route("/cases/<int:case_id>/edit", methods=["GET", "POST"])
@role_required("student")
def edit_case(case_id):
    case = get_case_for(current_user, case_id)
    if case.status != STATUS_NEW:
        # Once staff start working on a case the original request is frozen (T-T3).
        flash("This request can no longer be edited because staff have started working on it.", "warning")
        return redirect(url_for("student.case_detail", case_id=case.id))
    form = EditCaseForm(obj=case)
    if form.validate_on_submit():
        case.title = form.title.data.strip()
        case.description = form.description.data.strip()
        case.touch()
        log_event("case.updated", "case", case.reference)
        db.session.commit()
        flash("Your request has been updated.", "success")
        return redirect(url_for("student.case_detail", case_id=case.id))
    return render_template("student/edit_case.html", form=form, case=case)


@bp.route("/cases/<int:case_id>/messages", methods=["POST"])
@role_required("student")
def post_message(case_id):
    case = get_case_for(current_user, case_id)
    if case.status == STATUS_CLOSED:
        abort(400)
    form = MessageForm()
    if form.validate_on_submit():
        add_message(case, current_user, form.body.data.strip())
        # A student reply moves the case back to staff automatically.
        if case.status == STATUS_AWAITING:
            case.status = STATUS_IN_PROGRESS
            log_event("case.status_changed", "case", case.reference,
                      f"{STATUS_AWAITING} -> {STATUS_IN_PROGRESS} (student replied)")
        db.session.commit()
        flash("Message sent.", "success")
    else:
        flash("Message could not be sent: " + "; ".join(form.body.errors), "danger")
    return redirect(url_for("student.case_detail", case_id=case.id))
