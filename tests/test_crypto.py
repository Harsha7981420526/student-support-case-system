"""Unit tests for field-level encryption (SR7, T-I3, T-T4)."""
import pytest
from sqlalchemy import text

from app.crypto import DecryptionError, decrypt, encrypt
from app.models import SupportCase


def test_encrypt_decrypt_round_trip(app):
    secret = "I have a disability and need exam adjustments"
    token = encrypt(secret)
    assert token != secret
    assert secret not in token
    assert decrypt(token) == secret


def test_same_plaintext_gives_different_ciphertext(app):
    # Fernet uses a random IV, so identical inputs cannot be correlated.
    assert encrypt("same text") != encrypt("same text")


def test_tampered_ciphertext_is_rejected(app):
    token = encrypt("original")
    tampered = token[:-5] + ("A" if token[-5] != "A" else "B") + token[-4:]
    with pytest.raises(DecryptionError):
        decrypt(tampered)


def test_description_is_stored_encrypted_in_database(app, db):
    case = SupportCase(student_user_id=1, category="Wellbeing", title="Help",
                       description="Very private wellbeing detail")
    db.session.add(case)
    db.session.commit()

    raw = db.session.execute(text("SELECT description FROM support_cases")).scalar_one()
    assert "private" not in raw          # only ciphertext is in the DB file
    assert db.session.get(SupportCase, case.id).description == "Very private wellbeing detail"
