"""Admin routes: case allocation, records management, user management and
audit oversight. Every route requires the admin role (SR5, T-E1)."""
from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func

from ..audit import log_event, verify_chain
from ..case_views import handle_message, handle_note, handle_status, render_case
from ..extensions import db
from ..models import CATEGORIES, STATUSES, AuditLog, SupportCase, User
from ..security import hash_password, role_required
from ..services import (archive_case as svc_archive, assign_case as svc_assign,
                        delete_case_permanently, get_case_for, restore_case as svc_restore,
                        users_by_id)
from . import bp
from .forms import AssignForm, CreateUserForm, EditUserForm


def _active_staff():
    return User.query.filter_by(role="staff", active=True).order_by(User.name).all()


# --- Overview ----------------------------------------------------------------

@bp.route("/")
@role_required("admin")
def dashboard():
    live = SupportCase.query.filter_by(archived=False)
    by_status = dict(db.session.query(SupportCase.status, func.count())
                     .filter_by(archived=False).group_by(SupportCase.status).all())
    by_category = dict(db.session.query(SupportCase.category, func.count())
                       .filter_by(archived=False).group_by(SupportCase.category).all())
    unassigned = live.filter(SupportCase.assigned_staff_id.is_(None)).count()
    chain_ok, _ = verify_chain()
    return render_template("admin/dashboard.html",
                           by_status={s: by_status.get(s, 0) for s in STATUSES},
                           by_category={c: by_category.get(c, 0) for c in CATEGORIES},
                           unassigned=unassigned, total=live.count(),
                           user_count=User.query.count(), chain_ok=chain_ok)


# --- Cases -------------------------------------------------------------------

@bp.route("/cases")
@role_required("admin")
def cases():
    status = request.args.get("status", "")
    category = request.args.get("category", "")
    assignee = request.args.get("assignee", "")
    show_archived = request.args.get("archived") == "1"

    query = SupportCase.query.filter_by(archived=show_archived)
    if status in STATUSES:
        query = query.filter_by(status=status)
    if category in CATEGORIES:
        query = query.filter_by(category=category)
    if assignee == "none":
        query = query.filter(SupportCase.assigned_staff_id.is_(None))
    elif assignee.isdigit():
        query = query.filter_by(assigned_staff_id=int(assignee))

    case_list = query.order_by(SupportCase.updated_at.desc()).all()
    people = users_by_id([*(c.student_user_id for c in case_list),
                          *(c.assigned_staff_id for c in case_list)])
    return render_template("admin/cases.html", cases=case_list, people=people,
                           statuses=STATUSES, categories=CATEGORIES, staff=_active_staff(),
                           filters={"status": status, "category": category,
                                    "assignee": assignee, "archived": show_archived})


@bp.route("/cases/<int:case_id>")
@role_required("admin")
def case_detail(case_id):
    case = get_case_for(current_user, case_id, include_archived=True)
    form = AssignForm(staff_id=case.assigned_staff_id)
    form.staff_id.choices = [(s.id, s.name) for s in _active_staff()]
    return render_case("admin", case, assign_form=form if form.staff_id.choices else None)


@bp.route("/cases/<int:case_id>/messages", methods=["POST"])
@role_required("admin")
def post_message(case_id):
    return handle_message("admin", case_id)


@bp.route("/cases/<int:case_id>/notes", methods=["POST"])
@role_required("admin")
def add_note(case_id):
    return handle_note("admin", case_id)


@bp.route("/cases/<int:case_id>/status", methods=["POST"])
@role_required("admin")
def change_status(case_id):
    return handle_status("admin", case_id)


@bp.route("/cases/<int:case_id>/assign", methods=["POST"])
@role_required("admin")
def assign_case(case_id):
    case = get_case_for(current_user, case_id)
    form = AssignForm()
    form.staff_id.choices = [(s.id, s.name) for s in _active_staff()]
    if form.validate_on_submit():
        staff = db.session.get(User, form.staff_id.data)
        svc_assign(case, staff)
        db.session.commit()
        flash(f"Case assigned to {staff.name}.", "success")
    else:
        flash("Please choose an active staff member.", "danger")
    return redirect(url_for("admin.case_detail", case_id=case.id))


@bp.route("/cases/<int:case_id>/archive", methods=["POST"])
@role_required("admin")
def archive_case(case_id):
    case = get_case_for(current_user, case_id)
    svc_archive(case)
    db.session.commit()
    flash(f"{case.reference} archived.", "success")
    return redirect(url_for("admin.case_detail", case_id=case.id))


@bp.route("/cases/<int:case_id>/restore", methods=["POST"])
@role_required("admin")
def restore_case(case_id):
    case = get_case_for(current_user, case_id, include_archived=True)
    svc_restore(case)
    db.session.commit()
    flash(f"{case.reference} restored.", "success")
    return redirect(url_for("admin.case_detail", case_id=case.id))


@bp.route("/cases/<int:case_id>/delete", methods=["POST"])
@role_required("admin")
def delete_case(case_id):
    case = get_case_for(current_user, case_id, include_archived=True)
    reference = case.reference
    delete_case_permanently(case)  # refuses (400) unless already archived (SR16)
    db.session.commit()
    flash(f"{reference} permanently deleted.", "success")
    return redirect(url_for("admin.cases", archived=1))


# --- Users -------------------------------------------------------------------

@bp.route("/users")
@role_required("admin")
def users():
    role = request.args.get("role", "")
    query = User.query
    if role in ("student", "staff", "admin"):
        query = query.filter_by(role=role)
    return render_template("admin/users.html", users=query.order_by(User.role, User.name).all(),
                           current_role=role)


@bp.route("/users/new", methods=["GET", "POST"])
@role_required("admin")
def create_user():
    form = CreateUserForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            form.email.errors.append("An account with this email already exists.")
        else:
            user = User(name=form.name.data.strip(), email=email, role=form.role.data,
                        password_hash=hash_password(form.password.data))
            db.session.add(user)
            db.session.flush()
            log_event("user.created", "user", user.id, f"role={user.role}")
            db.session.commit()
            flash(f"{user.role.title()} account created for {user.name}.", "success")
            return redirect(url_for("admin.users"))
    return render_template("admin/user_form.html", form=form)


@bp.route("/users/<int:user_id>", methods=["GET", "POST"])
@role_required("admin")
def edit_user(user_id):
    user = db.session.get(User, user_id) or abort(404)
    form = EditUserForm(obj=user)
    if form.validate_on_submit():
        if user.id == current_user.id and (form.role.data != "admin" or not form.active.data):
            # Prevents an admin locking everyone out by demoting themself (T-E4).
            flash("You cannot remove your own admin access or deactivate yourself.", "danger")
            return redirect(url_for("admin.edit_user", user_id=user.id))
        if form.role.data == "student" and not user.student_id:
            flash("Only accounts registered with a student ID can be students.", "danger")
            return redirect(url_for("admin.edit_user", user_id=user.id))
        changes = []
        if form.role.data != user.role:
            changes.append(f"role {user.role} -> {form.role.data}")
            user.role = form.role.data
        if form.active.data != user.active:
            changes.append("activated" if form.active.data else "deactivated")
            user.active = form.active.data
        if changes:
            user.session_version += 1  # force re-login with new privileges (T-E3)
            log_event("user.updated", "user", user.id, "; ".join(changes))
            db.session.commit()
            flash("User updated. Their existing sessions have been signed out.", "success")
        return redirect(url_for("admin.users"))
    return render_template("admin/user_edit.html", form=form, user=user)


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@role_required("admin")
def unlock_user(user_id):
    user = db.session.get(User, user_id) or abort(404)
    user.locked_until = None
    user.failed_logins = 0
    log_event("user.unlocked", "user", user.id)
    db.session.commit()
    flash(f"{user.name}'s account has been unlocked.", "success")
    return redirect(url_for("admin.users"))


# --- Audit -------------------------------------------------------------------

@bp.route("/audit")
@role_required("admin")
def audit():
    action = request.args.get("action", "")
    page = request.args.get("page", 1, type=int)
    query = AuditLog.query
    if action:
        query = query.filter(AuditLog.action.startswith(action[:50]))
    pagination = query.order_by(AuditLog.id.desc()).paginate(page=page, per_page=50, error_out=False)
    actors = users_by_id(e.actor_user_id for e in pagination.items)
    actions = [a for (a,) in db.session.query(AuditLog.action).distinct().order_by(AuditLog.action)]
    chain_ok, broken_id = verify_chain()
    return render_template("admin/audit.html", pagination=pagination, actors=actors,
                           actions=actions, current_action=action,
                           chain_ok=chain_ok, broken_id=broken_id)
