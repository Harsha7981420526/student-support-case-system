"""Unit tests for the hash-chained audit log (SR13, T-R1, T-R2)."""
from app.audit import GENESIS_HASH, log_event, verify_chain
from app.models import AuditLog


def test_entries_are_chained(app, db):
    first = log_event("test.one")
    second = log_event("test.two")
    db.session.commit()
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.entry_hash
    assert verify_chain() == (True, None)


def test_modifying_an_entry_is_detected(app, db):
    log_event("case.status_changed", "case", 1, "New -> Closed")
    entry = log_event("case.note_added", "case", 1)
    log_event("auth.logout")
    db.session.commit()

    entry.details = "covering my tracks"
    db.session.commit()
    ok, broken_id = verify_chain()
    assert ok is False
    assert broken_id == entry.id


def test_deleting_an_entry_is_detected(app, db):
    log_event("a")
    middle = log_event("b")
    log_event("c")
    db.session.commit()
    db.session.delete(middle)
    db.session.commit()
    assert verify_chain()[0] is False


def test_audit_log_lives_in_separate_database(app, db):
    # The audit table must not exist in the cases database (SR8).
    log_event("x")
    db.session.commit()
    assert AuditLog.__bind_key__ == "audit"
    cases_tables = db.inspect(db.engine).get_table_names()
    assert "audit_log" not in cases_tables
    assert "users" not in cases_tables
