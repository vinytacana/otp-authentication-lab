"""A small, deterministic TOTP core for educational use."""

import base64
import binascii
import hashlib
import math
from datetime import datetime, timezone

import pyotp


def generate_secret() -> str:
    """Generate a Base32 secret using PyOTP's cryptographic random source."""
    return pyotp.random_base32()


def _totp(secret: str) -> pyotp.TOTP:
    if not isinstance(secret, str) or not secret or not secret.isascii():
        raise ValueError("Secret must be a nonempty Base32 string")
    if any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for character in secret):
        raise ValueError("Secret must use uppercase, unpadded Base32")
    try:
        decoded = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=False)
    except (binascii.Error, ValueError) as error:
        raise ValueError("Secret must be valid Base32") from error
    if not decoded or base64.b32encode(decoded).decode().rstrip("=") != secret:
        raise ValueError("Secret must be valid canonical Base32")
    return pyotp.TOTP(secret, digits=6, interval=30, digest=hashlib.sha1)


def _time(timestamp: int | float) -> datetime:
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        raise ValueError("Timestamp must be a nonnegative Unix timestamp")
    if timestamp < 0 or (isinstance(timestamp, float) and not math.isfinite(timestamp)):
        raise ValueError("Timestamp must be a nonnegative Unix timestamp")
    try:
        # Floor before conversion so rounding cannot advance the TOTP window.
        return datetime.fromtimestamp(math.floor(timestamp), tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError("Timestamp is out of range") from error


def generate_code(secret: str, timestamp: int | float) -> str:
    """Return the six-digit TOTP for the given Unix timestamp."""
    return _totp(secret).at(_time(timestamp))


def verify_code(secret: str, code: str, timestamp: int | float) -> bool:
    """Check a code against the current time step only."""
    totp = _totp(secret)
    time = _time(timestamp)
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        raise ValueError("Code must contain exactly six ASCII digits")
    return totp.verify(code, for_time=time, valid_window=0)


def provisioning_uri(secret: str, account: str, issuer: str) -> str:
    """Return an otpauth URI for a demonstration account."""
    totp = _totp(secret)
    for value in (account, issuer):
        if not isinstance(value, str) or not value.strip() or ":" in value:
            raise ValueError("Account and issuer must be nonempty and contain no colon")
    return totp.provisioning_uri(name=account, issuer_name=issuer)
