"""Password hashing and credential validation for Web UI initial setup and username/password login."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

USERNAME_RE = re.compile(r"\A[A-Za-z0-9._-]{2,64}\Z")
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 128

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 2
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024

# Precomputed dummy hash for constant-work verification when a username does not exist.
_DUMMY_SALT = b"aiagent_dummy_salt_0"
_DUMMY_DK = hashlib.scrypt(
    b"dummy-password-for-timing-equalization",
    salt=_DUMMY_SALT,
    n=_SCRYPT_N,
    r=_SCRYPT_R,
    p=_SCRYPT_P,
    maxmem=_SCRYPT_MAXMEM,
    dklen=_SCRYPT_DKLEN,
)
DUMMY_PASSWORD_HASH = (
    f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
    f"{base64.urlsafe_b64encode(_DUMMY_SALT).decode('ascii')}$"
    f"{base64.urlsafe_b64encode(_DUMMY_DK).decode('ascii')}"
)


class PasswordValidationError(ValueError):
    """Raised when a username or password fails format/policy validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def validate_username(raw: object) -> str:
    """Validate and normalize a login username (2-64 ASCII letters, digits, ., _, -)."""
    if not isinstance(raw, str):
        raise PasswordValidationError("INVALID_USERNAME", "Username must be a string.")
    cleaned = raw.strip()
    if not USERNAME_RE.fullmatch(cleaned):
        raise PasswordValidationError(
            "INVALID_USERNAME",
            "Username must be 2-64 characters using only letters, digits, '.', '_', or '-'.",
        )
    return cleaned


def validate_password(raw: object) -> str:
    """Validate a user password length (8-128 characters, non-whitespace-only)."""
    if not isinstance(raw, str):
        raise PasswordValidationError("INVALID_PASSWORD", "Password must be a string.")
    if len(raw) < PASSWORD_MIN_LEN or len(raw) > PASSWORD_MAX_LEN or not raw.strip():
        raise PasswordValidationError(
            "INVALID_PASSWORD",
            f"Password must be between {PASSWORD_MIN_LEN} and {PASSWORD_MAX_LEN} characters.",
        )
    return raw


def hash_password(password: str) -> str:
    """Derive a salted scrypt password hash string."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(dk).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
    except (ValueError, TypeError):
        return False
    if n < 1024 or n > 1048576 or (n & (n - 1)) != 0 or r < 1 or r > 64 or p < 1 or p > 16:
        return False
    if len(salt) < 8 or len(expected) < 16:
        return False
    try:
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=_SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(derived, expected)
