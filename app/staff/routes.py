"""Staff routes: advisers only see and change cases assigned to them (SR5, T-E2)."""
from flask import render_template, request
from flask_login import current_user

from ..case_views import handle_message, handle_note, handle_status, render_case
from ..models import STATUSES, SupportCase
from ..security import role_required
from ..services import get_case_for, users_by_id
from . import bp


@bp.route("/")
@role_required("staff")
def dashboard():
    status = request.args.get("status", "")
    query = SupportCase.query.filter_by(assigned_staff_id=current_user.id, archived=False)
    if status in STATUSES:  # ignore anything not on the allow-list
        query = query.filter_by(status=status)
    cases = query.order_by(SupportCase.updated_at.desc()).all()

    all_mine = SupportCase.query.filter_by(assigned_staff_id=current_user.id, archived=False).all()
    counts = {s: sum(1 for c in all_mine if c.status == s) for s in STATUSES}
    students = users_by_id(c.student_user_id for c in cases)
    return render_template("staff/dashboard.html", cases=cases, students=students,
                           counts=counts, statuses=STATUSES, current_status=status)


@bp.route("/cases/<int:case_id>")
@role_required("staff")
def case_detail(case_id):
    return render_case("staff", get_case_for(current_user, case_id))


@bp.route("/cases/<int:case_id>/messages", methods=["POST"])
@role_required("staff")
def post_message(case_id):
    return handle_message("staff", case_id)


@bp.route("/cases/<int:case_id>/notes", methods=["POST"])
@role_required("staff")
def add_note(case_id):
    return handle_note("staff", case_id)


@bp.route("/cases/<int:case_id>/status", methods=["POST"])
@role_required("staff")
def change_status(case_id):
    return handle_status("staff", case_id)
