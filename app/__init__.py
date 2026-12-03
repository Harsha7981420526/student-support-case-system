"""Student Support Case Management System - application factory."""
from flask import Flask


def create_app(config_name: str = "development") -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, instance_relative_config=True)

    @app.route("/")
    def index():
        return "Student Support Case Management System"

    return app
