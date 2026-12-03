"""Application configuration.

Secrets are read from environment variables (loaded from a git-ignored .env
file in development) so they never appear in source control (SR17).
"""
import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"

load_dotenv(BASE_DIR / ".env")

# Placeholder values that must never be used outside development/testing.
INSECURE_DEFAULTS = {"", "change-me", None}


class BaseConfig:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    ENCRYPTION_KEY = os.environ.get("ENCRYPTION_KEY")

    # Three physically separate databases (SR8): a leak or corruption of one
    # file does not expose the data held in the others.
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{INSTANCE_DIR / 'cases.db'}"
    SQLALCHEMY_BINDS = {
        "users": f"sqlite:///{INSTANCE_DIR / 'users.db'}",
        "audit": f"sqlite:///{INSTANCE_DIR / 'audit.db'}",
    }
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session security (SR12)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False  # overridden to True in production (HTTPS)
    REMEMBER_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # idle timeout
    SESSION_REFRESH_EACH_REQUEST = True

    # CSRF protection on every POST form (SR11)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Reject oversized requests (T-D2)
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024

    # Brute-force protection (SR4)
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = "memory://"
    RATELIMIT_HEADERS_ENABLED = True

    # Optional: restrict student self-registration to a university domain,
    # e.g. "leedstrinity.ac.uk". Empty means any domain (useful for the demo).
    STUDENT_EMAIL_DOMAIN = os.environ.get("STUDENT_EMAIL_DOMAIN", "")

    BCRYPT_ROUNDS = 12


class DevelopmentConfig(BaseConfig):
    # Development-only fallback keys so the app runs out of the box.
    # ProductionConfig refuses to start with these (see validate()).
    SECRET_KEY = BaseConfig.SECRET_KEY or "dev-only-insecure-secret-key"
    ENCRYPTION_KEY = BaseConfig.ENCRYPTION_KEY or "Yjl6c2VjdXJlLWRldi1vbmx5LWtleS0wMDAwMDAwMDA="


class TestingConfig(BaseConfig):
    TESTING = True
    SECRET_KEY = "test-secret-key"
    ENCRYPTION_KEY = "dGVzdC1rZXktdGVzdC1rZXktdGVzdC1rZXktdGVzdDE="
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_BINDS = {"users": "sqlite:///:memory:", "audit": "sqlite:///:memory:"}
    RATELIMIT_ENABLED = False
    # CSRF is switched off for most tests to keep them readable; a dedicated
    # test re-enables it to prove protection works (tests/test_security.py).
    WTF_CSRF_ENABLED = False
    BCRYPT_ROUNDS = 4  # fast hashing for tests only


class ProductionConfig(BaseConfig):
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True

    @classmethod
    def validate(cls):
        """Refuse to start in production with missing or placeholder secrets."""
        if cls.SECRET_KEY in INSECURE_DEFAULTS or cls.ENCRYPTION_KEY in INSECURE_DEFAULTS:
            raise RuntimeError(
                "SECRET_KEY and ENCRYPTION_KEY must be set in the environment for production."
            )


CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
