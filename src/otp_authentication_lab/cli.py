"""Local command-line demonstration of TOTP provisioning and verification."""

import argparse
import getpass
import math
import os
import sys
import time
import warnings
from pathlib import Path

import qrcode
from qrcode.image.pure import PyPNGImage

from .totp import generate_code, generate_secret, provisioning_uri, verify_code


PRIVATE = Path(".private")
DEMO = PRIVATE / "demo"
SECRET = DEMO / "secret.txt"
QR = DEMO / "provisioning.png"


def setup() -> None:
    """Create a disposable token and its provisioning QR without overwriting."""
    if PRIVATE.is_symlink():
        raise OSError("The private directory must not be a symbolic link")
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    os.chmod(PRIVATE, 0o700)
    try:
        DEMO.mkdir(mode=0o700)
    except FileExistsError as error:
        raise FileExistsError("Demo configuration already exists in .private/demo") from error

    try:
        secret = generate_secret()
        uri = provisioning_uri(secret, "Demo", "OTP Authentication Lab")
        image = qrcode.make(uri, image_factory=PyPNGImage)
        with open(SECRET, "x", opener=_private_opener) as secret_file:
            secret_file.write(secret)
        with open(QR, "xb", opener=_private_opener) as qr_file:
            image.save(qr_file)
    except Exception:
        SECRET.unlink(missing_ok=True)
        QR.unlink(missing_ok=True)
        DEMO.rmdir()
        raise
    print("Demo configured. Open .private/demo/provisioning.png to scan the QR code.")


def _private_opener(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def _read_secret() -> str:
    try:
        return SECRET.read_text().strip()
    except FileNotFoundError as error:
        raise ValueError("Demo is not configured. Run setup first.") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Educational TOTP demonstration")
    parser.add_argument("command", choices=("setup", "generate", "verify"))
    args = parser.parse_args(argv)

    try:
        if args.command == "setup":
            setup()
        elif args.command == "generate":
            secret = _read_secret()
            timestamp = time.time()
            code = generate_code(secret, timestamp)
            remaining = math.ceil(30 - (timestamp % 30))
            print(f"Code: {code}")
            print(f"Valid for up to {remaining} seconds")
        else:
            secret = _read_secret()
            try:
                # Abort before getpass falls back to potentially visible input.
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    code = getpass.getpass("Enter the six-digit code: ")
            except getpass.GetPassWarning as error:
                raise ValueError("Cannot securely read code without hidden input.") from error
            if verify_code(secret, code, time.time()):
                print("Code accepted.")
                return 0
            print("Code rejected.")
            return 1
    except (ValueError, OSError, EOFError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
