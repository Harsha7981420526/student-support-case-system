from flask import render_template

from ..security import role_required
from . import bp


@bp.route("/")
@role_required("staff")
def dashboard():
    return render_template("staff/dashboard.html", cases=[])
