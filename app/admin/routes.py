from flask import render_template

from ..security import role_required
from . import bp


@bp.route("/")
@role_required("admin")
def dashboard():
    return render_template("admin/dashboard.html")


@bp.route("/cases")
@role_required("admin")
def cases():
    return render_template("admin/dashboard.html")


@bp.route("/users")
@role_required("admin")
def users():
    return render_template("admin/dashboard.html")


@bp.route("/audit")
@role_required("admin")
def audit():
    return render_template("admin/dashboard.html")
