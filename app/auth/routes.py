"""Authentication routes (SR1-SR4, SR12)."""
from datetime import datetime, timedelta, timezone

from flask import current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..audit import log_event
from ..extensions import db, limiter, login_manager
from ..models import User
from ..security import check_password, dummy_password_check, hash_password, is_safe_redirect
from . import bp
from .forms import ChangePasswordForm, LoginForm, RegistrationForm

GENERIC_LOGIN_ERROR = "Invalid email or password, or the account is temporarily locked."

login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to continue."
login_manager.login_message_category = "info"
# "strong" protection drops the session if the client's IP/user-agent
# fingerprint changes, limiting the value of a stolen cookie (T-S2).
login_manager.session_protection = "strong"


@login_manager.user_loader
def load_user(session_token: str):
    """Load the user from the session token "<id>:<session_version>".

    If the stored version no longer matches (after logout, password change,
    role change or deactivation) the session is rejected (T-E3).
    """
    try:
        user_id, version = (int(part) for part in session_token.split(":", 1))
    except (ValueError, AttributeError):
        return None
    user = db.session.get(User, user_id)
    if user is None or user.session_version != version or not user.active:
        return None
    return user


def _utcnow():
    return datetime.now(timezone.utc)


def _as_aware(dt):
    # SQLite returns naive datetimes; treat them as UTC.
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def dashboard_for(user) -> str:
    return url_for({"student": "student.dashboard", "staff": "staff.dashboard",
                    "admin": "admin.dashboard"}[user.role])


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(dashboard_for(current_user))
    form = RegistrationForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        student_id = form.student_id.data.strip().upper()
        domain = current_app.config.get("STUDENT_EMAIL_DOMAIN")
        if domain and not email.endswith("@" + domain.lower()):
            form.email.errors.append(f"Please use your @{domain} email address.")
        elif User.query.filter((User.email == email) | (User.student_id == student_id)).first():
            flash("An account with this email or student ID already exists.", "danger")
        else:
            user = User(student_id=student_id, name=form.name.data.strip(), email=email,
                        course=form.course.data.strip(), role="student",
                        password_hash=hash_password(form.password.data))
            db.session.add(user)
            db.session.flush()
            log_event("auth.register", "user", user.id, actor=user)
            db.session.commit()
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(dashboard_for(current_user))
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()

        if user is None:
            dummy_password_check(form.password.data)  # equalise timing (T-I6)
            log_event("auth.login_failed", details="unknown account")
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "danger")
            return render_template("auth/login.html", form=form), 401

        locked_until = _as_aware(user.locked_until)
        if locked_until and locked_until > _utcnow():
            log_event("auth.login_blocked_locked", "user", user.id, actor=user)
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "danger")
            return render_template("auth/login.html", form=form), 401

        if not check_password(form.password.data, user.password_hash) or not user.active:
            user.failed_logins += 1
            log_event("auth.login_failed", "user", user.id, actor=user)
            if user.failed_logins >= current_app.config["MAX_FAILED_LOGINS"]:
                user.locked_until = _utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
                user.failed_logins = 0
                log_event("auth.account_locked", "user", user.id, actor=user)
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "danger")
            return render_template("auth/login.html", form=form), 401

        # Success: clear the old session first to prevent fixation (T-S3).
        next_url = request.args.get("next")
        session.clear()
        user.failed_logins = 0
        user.locked_until = None
        user.last_login = _utcnow()
        login_user(user)
        session.permanent = True  # applies the 30-minute idle timeout
        log_event("auth.login", "user", user.id)
        db.session.commit()
        flash(f"Welcome back, {user.name}.", "success")
        if is_safe_redirect(next_url):
            return redirect(next_url)
        return redirect(dashboard_for(user))
    return render_template("auth/login.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    # POST + CSRF token so a malicious page cannot log users out.
    # Bumping the version invalidates every copy of this user's session.
    current_user.session_version += 1
    log_event("auth.logout", "user", current_user.id)
    db.session.commit()
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not check_password(form.current_password.data, current_user.password_hash):
            form.current_password.errors.append("Current password is incorrect.")
        else:
            user = current_user._get_current_object()
            user.password_hash = hash_password(form.new_password.data)
            user.session_version += 1  # sign out other sessions
            log_event("auth.password_changed", "user", user.id)
            db.session.commit()
            session.clear()
            login_user(user)
            session.permanent = True
            flash("Password changed. Other sessions have been signed out.", "success")
            return redirect(dashboard_for(user))
    return render_template("auth/change_password.html", form=form)
