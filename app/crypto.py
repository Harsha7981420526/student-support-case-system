"""Field-level encryption for highly sensitive data (SR7).

Support request descriptions, messages and internal staff notes are encrypted
with Fernet (AES-128-CBC for confidentiality plus HMAC-SHA256 for integrity)
before they are written to the database. The key lives in the environment,
never in the database, so a stolen database file or backup is unreadable.

Fernet was chosen over hand-rolled AES because it is an authenticated,
misuse-resistant construction from the widely audited `cryptography` library:
it handles IVs, padding and integrity checking for us.
"""
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from sqlalchemy.types import Text, TypeDecorator


class DecryptionError(Exception):
    """Raised when stored ciphertext has been tampered with or the key is wrong."""


def init_crypto(app):
    """Create the Fernet cipher once at start-up and store it on the app."""
    key = app.config.get("ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("ENCRYPTION_KEY is not configured.")
    try:
        app.extensions["fernet"] = Fernet(key.encode() if isinstance(key, str) else key)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("ENCRYPTION_KEY is not a valid Fernet key.") from exc


def _cipher() -> Fernet:
    return current_app.extensions["fernet"]


def encrypt(plaintext: str) -> str:
    """Encrypt a string and return the ciphertext as text."""
    return _cipher().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    """Decrypt ciphertext; raise DecryptionError if it was modified (T-T4)."""
    try:
        return _cipher().decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise DecryptionError("Stored data failed its integrity check.") from exc


class EncryptedText(TypeDecorator):
    """SQLAlchemy column type that transparently encrypts on write and decrypts on read.

    Application code works with normal strings; only ciphertext ever reaches
    the database file.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return encrypt(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return decrypt(value)
