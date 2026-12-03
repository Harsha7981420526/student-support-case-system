"""Unit tests for password hashing and policy (SR2, SR3)."""
import pytest

from app.security import check_password, hash_password, password_policy_errors


def test_hash_is_not_plaintext_and_verifies(app):
    hashed = hash_password("CorrectHorse42battery")
    assert "CorrectHorse" not in hashed
    assert hashed.startswith("$2b$")  # bcrypt format
    assert check_password("CorrectHorse42battery", hashed)
    assert not check_password("wrong-password-123", hashed)


def test_same_password_gets_unique_salt(app):
    assert hash_password("CorrectHorse42battery") != hash_password("CorrectHorse42battery")


@pytest.mark.parametrize("password, reason", [
    ("Short1", "at least 12"),
    ("allletterspassword", "number"),
    ("123456789012345", "letter"),
    ("password1234", "too common"),
    ("A1" * 40, "at most"),
])
def test_weak_passwords_rejected(password, reason):
    errors = password_policy_errors(password)
    assert any(reason in e for e in errors)


def test_strong_password_accepted():
    assert password_policy_errors("CorrectHorse42battery") == []
