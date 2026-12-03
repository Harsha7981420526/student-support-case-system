"""Database models.

Data is split across three separate SQLite databases (SR8):

* users.db  - accounts, password hashes, roles and lockout state  (bind "users")
* cases.db  - support cases, messages and internal notes          (default bind)
* audit.db  - append-only, hash-chained audit trail                 (bind "audit")

Because the databases are separate, foreign keys between them cannot be
enforced by SQLite; user references in cases.db are plain integer IDs that
the application validates (see services.py). This is a deliberate trade-off
for isolation, discussed in the evaluation report.
"""
from datetime import datetime, timezone

from flask_login import UserMixin

from .crypto import EncryptedText
from .extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --- Allow-lists used for server-side validation (SR9) ---------------------

ROLES = ("student", "staff", "admin")

CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")

STATUS_NEW = "New"
STATUS_IN_PROGRESS = "In Progress"
STATUS_AWAITING = "Awaiting Student"
STATUS_CLOSED = "Closed"
STATUSES = (STATUS_NEW, STATUS_IN_PROGRESS, STATUS_AWAITING, STATUS_CLOSED)

# Permitted case lifecycle transitions (T-T3): prevents arbitrary status jumps.
ALLOWED_TRANSITIONS = {
    STATUS_NEW: {STATUS_IN_PROGRESS, STATUS_CLOSED},
    STATUS_IN_PROGRESS: {STATUS_AWAITING, STATUS_CLOSED},
    STATUS_AWAITING: {STATUS_IN_PROGRESS, STATUS_CLOSED},
    STATUS_CLOSED: {STATUS_IN_PROGRESS},  # re-open
}


# --- users.db ---------------------------------------------------------------

class User(UserMixin, db.Model):
    __bind_key__ = "users"
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.String(12), unique=True, nullable=True)  # students only
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    course = db.Column(db.String(120), nullable=True)
    role = db.Column(db.String(10), nullable=False, default="student")
    password_hash = db.Column(db.String(60), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)

    # Brute-force protection (SR4)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    # Incremented on logout, password change, role change or deactivation so
    # that every existing session for this user becomes invalid (T-E3).
    session_version = db.Column(db.Integer, nullable=False, default=1)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_login = db.Column(db.DateTime(timezone=True), nullable=True)

    @property
    def is_active(self) -> bool:  # used by Flask-Login to block deactivated users
        return bool(self.active)

    def get_id(self) -> str:
        # The session stores "<id>:<version>"; see load_user in auth/__init__.py.
        return f"{self.id}:{self.session_version}"

    def has_role(self, *roles: str) -> bool:
        return self.role in roles

    def __repr__(self) -> str:  # never include sensitive fields in reprs/logs
        return f"<User {self.id} {self.role}>"


# --- cases.db ---------------------------------------------------------------

class SupportCase(db.Model):
    __tablename__ = "support_cases"

    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True, nullable=True, index=True)
    student_user_id = db.Column(db.Integer, nullable=False, index=True)
    category = db.Column(db.String(20), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(EncryptedText, nullable=False)  # encrypted (SR7)
    status = db.Column(db.String(20), nullable=False, default=STATUS_NEW)
    assigned_staff_id = db.Column(db.Integer, nullable=True, index=True)
    submitted_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    archived = db.Column(db.Boolean, nullable=False, default=False)
    archived_at = db.Column(db.DateTime(timezone=True), nullable=True)

    messages = db.relationship(
        "CaseMessage", backref="case", cascade="all, delete-orphan",
        order_by="CaseMessage.created_at",
    )
    # Internal notes are a separate table so they can never be loaded by
    # accident into a student's view (SR6).
    internal_notes = db.relationship(
        "InternalNote", backref="case", cascade="all, delete-orphan",
        order_by="InternalNote.created_at", lazy="select",
    )

    def touch(self) -> None:
        self.updated_at = utcnow()


class CaseMessage(db.Model):
    """Message visible to both the student and staff on a case."""

    __tablename__ = "case_messages"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("support_cases.id"), nullable=False, index=True)
    author_user_id = db.Column(db.Integer, nullable=False)
    body = db.Column(EncryptedText, nullable=False)  # encrypted (SR7)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class InternalNote(db.Model):
    """Staff-only note. Never shown to students (SR6)."""

    __tablename__ = "internal_notes"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("support_cases.id"), nullable=False, index=True)
    author_user_id = db.Column(db.Integer, nullable=False)
    body = db.Column(EncryptedText, nullable=False)  # encrypted (SR7)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


# --- audit.db ---------------------------------------------------------------

class AuditLog(db.Model):
    """Append-only audit record (SR13). Never updated or deleted by the app.

    Each row stores the SHA-256 hash of its own contents plus the previous
    row's hash, forming a chain: changing or removing any row breaks every
    hash after it, which `audit.verify_chain()` detects.
    """

    __bind_key__ = "audit"
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.String(32), nullable=False)  # ISO-8601 UTC, hashed verbatim
    actor_user_id = db.Column(db.Integer, nullable=True)  # None for anonymous events
    actor_role = db.Column(db.String(10), nullable=True)
    action = db.Column(db.String(50), nullable=False, index=True)
    target_type = db.Column(db.String(20), nullable=True)
    target_id = db.Column(db.String(30), nullable=True)
    details = db.Column(db.String(255), nullable=True)  # never contains sensitive content
    ip_address = db.Column(db.String(45), nullable=True)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)
