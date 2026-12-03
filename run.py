"""Development entry point: python run.py"""
from app import create_app

app = create_app()

if __name__ == "__main__":
    # Debug mode is for local development only - never enable it in production.
    app.run(debug=False)
