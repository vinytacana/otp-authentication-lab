# OTP Authentication Lab

An educational Python TOTP generator and verifier for use with Google Authenticator. It uses six-digit SHA-1 codes with a 30-second time step.

## Setup

From the repository directory, create an isolated environment and install the pinned dependencies:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

Create a disposable demo token and a provisioning QR image:

```sh
PYTHONPATH=src .venv/bin/python -m otp_authentication_lab.cli setup
xdg-open .private/demo/provisioning.png
```

In Google Authenticator, add an account by scanning the QR code. Keep the QR and local secret private. The command refuses to overwrite an existing demo. Both files live in `.private/demo/`, which is excluded from Git.

## Generate and verify

```sh
PYTHONPATH=src .venv/bin/python -m otp_authentication_lab.cli generate
PYTHONPATH=src .venv/bin/python -m otp_authentication_lab.cli verify
```

The first command shows the current code and its remaining time, rounded up to whole seconds. For verification, type the code displayed by the phone at the hidden prompt. Synchronize the phone and computer clocks. A code can change while it is being entered, so retry with the new code when necessary.

Exit status is 0 for success, 1 for a rejected code, and 2 for invalid input or configuration errors. After the demonstration, remove the demo entry from the authenticator and delete the local `.private/demo/` directory.

## Tests

```sh
PYTHONPATH=src .venv/bin/python -m pytest -q
.venv/bin/python -m pip check
```

## Limitations

This is a local demonstration, with the secret stored in plaintext. A valid code can be accepted repeatedly within the same time step, and attempts are not rate limited. Production authentication requires protected secret storage, replay prevention, rate limiting, clock synchronization, and a complete account authentication flow.
