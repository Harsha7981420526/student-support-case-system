"""Student Support Case Management System - application factory."""
import os

from flask import Flask

from .config import CONFIGS, INSTANCE_DIR
from .crypto import init_crypto
from .extensions import csrf, db, limiter, login_manager


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    config_name = config_name or os.environ.get("FLASK_ENV", "development")
    config_class = CONFIGS[config_name]
    if hasattr(config_class, "validate"):
        config_class.validate()  # production refuses insecure default secrets

    app = Flask(__name__, instance_path=str(INSTANCE_DIR))
    app.config.from_object(config_class)
    os.makedirs(app.instance_path, exist_ok=True)

    # Extensions
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    init_crypto(app)

    with app.app_context():
        from . import models  # noqa: F401  (register models before create_all)
        db.create_all()  # creates tables in all three databases

    @app.route("/")
    def index():
        return "Student Support Case Management System"

    return app
