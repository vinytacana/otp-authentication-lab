# OTP Authentication Lab

An educational Python application that generates and verifies time-based one-time passwords (TOTP) and provisions a demonstration token for Google Authenticator. It illustrates shared secrets, time windows, and verification. Phone integration remains to be demonstrated and confirmed.

## Architecture and files

The command-line interface uses PyOTP for a cryptographically random secret, TOTP calculation, and an otpauth provisioning URI. The qrcode and pypng packages render the URI as a local PNG. The phone and local verifier calculate codes independently from the same secret.

~~~text
src/otp_authentication_lab/totp.py  TOTP core and provisioning URI
src/otp_authentication_lab/cli.py   setup, generation and verification
tests/                              deterministic core and CLI tests
requirements.txt                    pinned runtime dependencies
requirements-dev.txt                pinned runtime and test dependencies
.private/demo/                      local secret and QR, ignored by Git
~~~

The profile uses HMAC-SHA-1, six digits, and a 30-second interval. Timestamps are floored before conversion, so a fraction immediately before a boundary remains in the previous window. Verification accepts only the current window.

## Installation

From the repository root, using Python 3 and a virtual environment:

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
~~~

For runtime use alone, install requirements.txt instead. PyOTP, qrcode, pypng and test dependency versions are pinned in the requirements files.

## Provision a demo token

~~~sh
PYTHONPATH=src .venv/bin/python -m otp_authentication_lab.cli setup
xdg-open .private/demo/provisioning.png
~~~

On a phone with Google Authenticator, add an account and scan the displayed QR code. The QR encodes the demo secret and must be kept private. Setup creates .private/demo/ with restricted permissions and refuses to overwrite an existing demo. Keep the QR out of screenshots and recordings. Synchronize the computer and phone clocks.

## Generate and verify

~~~sh
PYTHONPATH=src .venv/bin/python -m otp_authentication_lab.cli generate
PYTHONPATH=src .venv/bin/python -m otp_authentication_lab.cli verify
~~~

The first command prints the current six-digit code and remaining validity rounded up to whole seconds. At the second command, enter the code shown by Google Authenticator at the hidden prompt. The program reports acceptance or rejection without printing the entered code. If the terminal cannot disable echo, verification aborts with an error before fallback input is read. A code can expire while being entered, so retry with the new code after a window change.

Exit status is 0 for success, 1 for a rejected code and 2 for invalid input, unavailable hidden input, or configuration errors. Remove the demo token from the phone and delete .private/demo/ when the demonstration is finished. Removing it prevents recovery of that local demo token.

## Tests

~~~sh
PYTHONPATH=src .venv/bin/python -m pytest -q
.venv/bin/python -m pip check
~~~

On Python 3.14.10, a clean virtual environment installed from requirements-dev.txt passed 56 tests and pip check on 15 December 2026. Tests use fixed timestamps and public RFC vectors. They cover window boundaries, leading zeros, invalid and expired codes, the provisioning URI and QR, CLI behavior and hidden-input failure.

## Educational security limitations

The demo secret is stored in plaintext within the local private directory. File permissions and Git exclusions reduce accidental exposure, but anyone who obtains the secret or QR can generate matching codes. Use a dedicated secret-management system and controlled access for production.

A correct code can be accepted repeatedly during its current window. A production verifier must track consumed time steps atomically to prevent replay. This CLI does not rate limit attempts, and an authentication service must apply appropriate attempt limits. Clock drift can cause rejection because only the current window is accepted. TOTP verification alone is one component of an authentication system and requires a complete account and access-control design.
