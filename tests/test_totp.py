import base64
import math
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from otp_authentication_lab.totp import (
    generate_code,
    generate_secret,
    provisioning_uri,
    verify_code,
)

# Public SHA-1 secret from RFC 6238 Appendix B.
SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        (59, "287082"),
        (1111111109, "081804"),
        (1111111111, "050471"),
        (1234567890, "005924"),
        (2000000000, "279037"),
        (20000000000, "353130"),
    ],
)
def test_rfc_6238_six_digit_vectors(timestamp, expected):
    assert generate_code(SECRET, timestamp) == expected
    assert verify_code(SECRET, expected, timestamp)


def test_window_boundaries_and_expiration():
    previous = generate_code(SECRET, 29)
    current = generate_code(SECRET, 30)
    assert previous == generate_code(SECRET, 0)
    assert current == generate_code(SECRET, 59)
    assert previous != current
    assert verify_code(SECRET, previous, 29)
    assert not verify_code(SECRET, previous, 30)
    assert not verify_code(SECRET, current, 29)
    assert not verify_code(SECRET, "999999", 30)


def test_secret_generation():
    first = generate_secret()
    second = generate_secret()
    assert len(base64.b32decode(first)) >= 20
    assert first != second
    assert len(generate_code(first, 59)) == 6


def test_provisioning_uri():
    uri = provisioning_uri(SECRET, "Student + demo@example.com", "OTP Lab")
    parsed = urlparse(uri)
    parameters = parse_qs(parsed.query, strict_parsing=True)
    assert parsed.scheme == "otpauth"
    assert parsed.netloc == "totp"
    assert unquote(parsed.path) == "/OTP Lab:Student + demo@example.com"
    assert parameters["secret"] == [SECRET]
    assert parameters["issuer"] == ["OTP Lab"]
    assert parameters.get("algorithm", ["SHA1"]) == ["SHA1"]
    assert parameters.get("digits", ["6"]) == ["6"]
    assert parameters.get("period", ["30"]) == ["30"]
    assert "%20" in parsed.path
    assert "%2B" in parsed.path


@pytest.mark.parametrize("secret", ["", "abc", "ABC!", "A", "MZ", None, 123])
def test_invalid_secrets(secret):
    with pytest.raises(ValueError):
        generate_code(secret, 59)


@pytest.mark.parametrize("timestamp", [-1, float("nan"), float("inf"), True, "59", None, 10**30, 10**1000])
def test_invalid_timestamps(timestamp):
    with pytest.raises(ValueError):
        generate_code(SECRET, timestamp)


@pytest.mark.parametrize("code", ["12345", "1234567", "12a456", "１２３４５６", 123456, None])
def test_invalid_code_format(code):
    with pytest.raises(ValueError):
        verify_code(SECRET, code, 59)


@pytest.mark.parametrize(("account", "issuer"), [("", "Lab"), ("Name", " "), ("A:B", "Lab"), ("Name", "A:B"), (None, "Lab")])
def test_invalid_uri_labels(account, issuer):
    with pytest.raises(ValueError):
        provisioning_uri(SECRET, account, issuer)


@pytest.mark.parametrize("boundary", [30, 60, 90])
def test_fractional_window_boundaries(boundary):
    previous = generate_code(SECRET, boundary - 1)
    current = generate_code(SECRET, boundary)
    assert previous != current

    timestamps = (
        math.nextafter(float(boundary), -math.inf),
        boundary,
        math.nextafter(float(boundary), math.inf),
    )
    for timestamp in timestamps:
        expected = previous if timestamp < boundary else current
        other = current if timestamp < boundary else previous
        assert generate_code(SECRET, timestamp) == expected
        assert verify_code(SECRET, expected, timestamp)
        assert not verify_code(SECRET, other, timestamp)
