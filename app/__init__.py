"""Student Support Case Management System - application factory."""
import os

from flask import Flask, redirect, render_template
from flask_login import current_user

from .config import CONFIGS, INSTANCE_DIR
from .cli import init_cli
from .crypto import init_crypto
from .extensions import csrf, db, limiter, login_manager
from .hardening import init_hardening


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    config_name = config_name or os.environ.get("FLASK_ENV", "development")
    config_class = CONFIGS[config_name]
    if hasattr(config_class, "validate"):
        config_class.validate()  # production refuses insecure default secrets

    app = Flask(__name__, instance_path=str(INSTANCE_DIR))
    app.config.from_object(config_class)
    app.config["ENV_NAME"] = config_name
    os.makedirs(app.instance_path, exist_ok=True)

    # Extensions
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    init_crypto(app)
    init_hardening(app)
    init_cli(app)

    with app.app_context():
        from . import models  # noqa: F401  (register models before create_all)
        db.create_all()  # creates tables in all three databases

    # Blueprints, one per trust area / role
    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .staff import bp as staff_bp
    from .student import bp as student_bp

    for blueprint in (auth_bp, student_bp, staff_bp, admin_bp):
        app.register_blueprint(blueprint)

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            from .auth.routes import dashboard_for
            return redirect(dashboard_for(current_user))
        return render_template("index.html")

    return app
