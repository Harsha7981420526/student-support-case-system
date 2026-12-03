"""Reusable security helpers: password hashing, password policy and
role-based access control decorators."""
import re
from functools import wraps
from urllib.parse import urljoin, urlparse

import bcrypt
from flask import abort, current_app, request
from flask_login import current_user

# A small deny-list of very common passwords. In production this would be
# replaced by a large breached-password list (e.g. the HIBP k-anonymity API).
COMMON_PASSWORDS = {
    "password1234", "password12345", "123456789012", "qwerty123456", "letmein12345",
    "welcome12345", "iloveyou1234", "admin1234567", "university123", "student12345",
    "passw0rd1234", "abc123456789", "football1234", "monkey123456", "changeme1234",
}

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 64  # bcrypt only uses the first 72 bytes; we reject longer input


def hash_password(password: str) -> str:
    """Hash a password with bcrypt and a per-password random salt (SR2)."""
    rounds = current_app.config.get("BCRYPT_ROUNDS", 12)
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds)).decode("ascii")


def check_password(password: str, password_hash: str) -> bool:
    """Constant-time comparison of a password against its stored hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:
        return False


def dummy_password_check(password: str) -> None:
    """Spend the same time as a real check when the user does not exist,
    so response timing does not reveal which emails are registered (T-I6)."""
    if not hasattr(dummy_password_check, "_hash"):
        dummy_password_check._hash = hash_password("dummy-password-for-timing")
    check_password(password, dummy_password_check._hash)


def password_policy_errors(password: str) -> list[str]:
    """Return a list of reasons the password breaks the policy (SR3)."""
    errors = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH or len(password.encode("utf-8")) > 72:
        errors.append(f"must be at most {MAX_PASSWORD_LENGTH} characters")
    if not re.search(r"[A-Za-z]", password):
        errors.append("must contain a letter")
    if not re.search(r"\d", password):
        errors.append("must contain a number")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("is too common")
    return errors


def role_required(*roles: str):
    """Allow the view only for logged-in users with one of the given roles (SR5).

    Unauthenticated users are sent to the login page; authenticated users
    with the wrong role get 403 Forbidden (T-E1).
    """
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return current_app.login_manager.unauthorized()
            if not current_user.has_role(*roles):
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def is_safe_redirect(target: str | None) -> bool:
    """Only allow redirects back to this site, preventing open redirects."""
    if not target:
        return False
    host = urlparse(request.host_url)
    dest = urlparse(urljoin(request.host_url, target))
    return dest.scheme in ("http", "https") and host.netloc == dest.netloc
