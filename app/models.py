"""Database models."""
from datetime import datetime, timezone

from flask_login import UserMixin

from .crypto import EncryptedText
from .extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


ROLES = ("student", "staff", "admin")

CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")

STATUS_NEW = "New"
STATUS_IN_PROGRESS = "In Progress"
STATUS_AWAITING = "Awaiting Student"
STATUS_CLOSED = "Closed"
STATUSES = (STATUS_NEW, STATUS_IN_PROGRESS, STATUS_AWAITING, STATUS_CLOSED)

ALLOWED_TRANSITIONS = {
    STATUS_NEW: {STATUS_IN_PROGRESS, STATUS_CLOSED},
    STATUS_IN_PROGRESS: {STATUS_AWAITING, STATUS_CLOSED},
    STATUS_AWAITING: {STATUS_IN_PROGRESS, STATUS_CLOSED},
    STATUS_CLOSED: {STATUS_IN_PROGRESS},
}


class User(UserMixin, db.Model):
    __bind_key__ = "users"
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.String(12), unique=True, nullable=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    course = db.Column(db.String(120), nullable=True)
    role = db.Column(db.String(10), nullable=False, default="student")
    password_hash = db.Column(db.String(60), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)

    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    # Incremented to invalidate every existing session for this user.
    session_version = db.Column(db.Integer, nullable=False, default=1)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_login = db.Column(db.DateTime(timezone=True), nullable=True)

    @property
    def is_active(self) -> bool:
        return bool(self.active)

    def get_id(self) -> str:
        return f"{self.id}:{self.session_version}"

    def has_role(self, *roles: str) -> bool:
        return self.role in roles

    def __repr__(self) -> str:
        return f"<User {self.id} {self.role}>"


class SupportCase(db.Model):
    __tablename__ = "support_cases"

    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True, nullable=True, index=True)
    student_user_id = db.Column(db.Integer, nullable=False, index=True)
    category = db.Column(db.String(20), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(EncryptedText, nullable=False)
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
    body = db.Column(EncryptedText, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class InternalNote(db.Model):
    """Staff-only note. Never shown to students."""

    __tablename__ = "internal_notes"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("support_cases.id"), nullable=False, index=True)
    author_user_id = db.Column(db.Integer, nullable=False)
    body = db.Column(EncryptedText, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class AuditLog(db.Model):
    """Append-only audit record. Never updated or deleted by the app."""

    __bind_key__ = "audit"
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.String(32), nullable=False)
    actor_user_id = db.Column(db.Integer, nullable=True)
    actor_role = db.Column(db.String(10), nullable=True)
    action = db.Column(db.String(50), nullable=False, index=True)
    target_type = db.Column(db.String(20), nullable=True)
    target_id = db.Column(db.String(30), nullable=True)
    details = db.Column(db.String(255), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)
