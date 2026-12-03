from flask import render_template

from ..security import role_required
from . import bp


@bp.route("/")
@role_required("student")
def dashboard():
    return render_template("student/dashboard.html", cases=[])


@bp.route("/cases/new")
@role_required("student")
def new_case():
    return render_template("student/dashboard.html", cases=[])
