"""Tamper-evident audit logging (SR13, mitigates T-R1 and T-R2).

Every security-relevant action is recorded with who did it, what they did,
to which record and when. Entries are hash-chained:

    entry_hash = SHA256(prev_hash | timestamp | actor | action | target | details | ip)

so editing or deleting an earlier entry invalidates all later hashes.
Details must never contain sensitive content such as descriptions or notes.
"""
import hashlib
from datetime import datetime, timezone

from flask import has_request_context, request
from flask_login import current_user

from .extensions import db
from .models import AuditLog

GENESIS_HASH = "0" * 64


def _compute_hash(prev_hash: str, entry: AuditLog) -> str:
    parts = [
        prev_hash,
        entry.timestamp,
        str(entry.actor_user_id or ""),
        entry.actor_role or "",
        entry.action,
        entry.target_type or "",
        entry.target_id or "",
        entry.details or "",
        entry.ip_address or "",
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def log_event(action: str, target_type: str | None = None, target_id=None,
              details: str | None = None, actor=None) -> AuditLog:
    """Add an audit entry to the current session. The caller commits.

    `actor` defaults to the logged-in user; pass it explicitly for events such
    as failed logins where nobody is authenticated yet.
    """
    if actor is None and has_request_context() and current_user.is_authenticated:
        actor = current_user

    last = db.session.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last.entry_hash if last else GENESIS_HASH

    entry = AuditLog(
        timestamp=datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        actor_user_id=getattr(actor, "id", None),
        actor_role=getattr(actor, "role", None),
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=(details or "")[:255] or None,
        ip_address=request.remote_addr if has_request_context() else None,
        prev_hash=prev_hash,
    )
    entry.entry_hash = _compute_hash(prev_hash, entry)
    db.session.add(entry)
    db.session.flush()  # so the next log_event in this transaction chains to it
    return entry


def verify_chain() -> tuple[bool, int | None]:
    """Recompute every hash. Returns (ok, id_of_first_broken_entry)."""
    prev_hash = GENESIS_HASH
    for entry in db.session.query(AuditLog).order_by(AuditLog.id.asc()).yield_per(500):
        if entry.prev_hash != prev_hash or _compute_hash(prev_hash, entry) != entry.entry_hash:
            return False, entry.id
        prev_hash = entry.entry_hash
    return True, None
