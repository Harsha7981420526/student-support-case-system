"""Staff blueprint: manage cases assigned to the logged-in adviser."""
from flask import Blueprint

bp = Blueprint("staff", __name__, url_prefix="/staff")

from . import routes  # noqa: E402,F401
