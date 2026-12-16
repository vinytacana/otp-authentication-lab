import base64
import math
import stat
from urllib.parse import parse_qs, unquote, urlparse

import png
import pytest
import qrcode

from otp_authentication_lab import cli
from otp_authentication_lab.totp import generate_code


SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "generate_secret", lambda: SECRET)
    return tmp_path


def test_setup_creates_private_qr_and_refuses_overwrite(workspace, capsys):
    assert cli.main(["setup"]) == 0
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    assert "otpauth:" not in output.out + output.err
    assert stat.S_IMODE(cli.PRIVATE.stat().st_mode) == 0o700
    assert stat.S_IMODE(cli.DEMO.stat().st_mode) == 0o700
    assert stat.S_IMODE(cli.SECRET.stat().st_mode) == 0o600
    assert stat.S_IMODE(cli.QR.stat().st_mode) == 0o600
    original_secret = cli.SECRET.read_text()
    original_qr = cli.QR.read_bytes()
    assert original_secret == SECRET
    assert original_qr.startswith(b"\x89PNG\r\n\x1a\n")
    assert cli.main(["setup"]) == 2
    assert cli.SECRET.read_text() == original_secret
    assert cli.QR.read_bytes() == original_qr


def test_qr_contains_expected_provisioning_data(workspace, monkeypatch):
    original_make = qrcode.make
    captured = {}

    def capture_make(data, **kwargs):
        captured["uri"] = data
        return original_make(data, **kwargs)

    monkeypatch.setattr(cli.qrcode, "make", capture_make)
    assert cli.main(["setup"]) == 0
    uri = urlparse(captured["uri"])
    assert uri.scheme == "otpauth" and uri.netloc == "totp"
    assert unquote(uri.path) == "/OTP Authentication Lab:Demo"
    assert parse_qs(uri.query)["secret"] == [SECRET]
    assert parse_qs(uri.query)["issuer"] == ["OTP Authentication Lab"]

    width, height, rows, info = png.Reader(filename=str(cli.QR)).read()
    pixels = list(rows)
    expected = qrcode.QRCode()
    expected.add_data(captured["uri"])
    expected.make(fit=True)
    matrix = expected.get_matrix()
    assert width == height == len(matrix) * 10
    assert info["planes"] == 1
    for row, expected_row in enumerate(matrix):
        for column, dark in enumerate(expected_row):
            assert pixels[row * 10 + 5][column * 10 + 5] == (0 if dark else (1 << info["bitdepth"]) - 1)


@pytest.mark.parametrize(
    ("timestamp", "seconds"),
    [(math.nextafter(30.0, -math.inf), 1), (30.0, 30), (math.nextafter(30.0, math.inf), 30),
     (math.nextafter(60.0, -math.inf), 1), (60.0, 30)],
)
def test_generate_countdown_matches_window(workspace, monkeypatch, capsys, timestamp, seconds):
    assert cli.main(["setup"]) == 0
    capsys.readouterr()
    monkeypatch.setattr(cli.time, "time", lambda: timestamp)
    assert cli.main(["generate"]) == 0
    output = capsys.readouterr().out
    assert f"Code: {generate_code(SECRET, timestamp)}" in output
    assert f"Valid for up to {seconds} seconds" in output


def test_generate_preserves_leading_zero(workspace, monkeypatch, capsys):
    assert cli.main(["setup"]) == 0
    capsys.readouterr()
    monkeypatch.setattr(cli.time, "time", lambda: 1234567890)
    assert cli.main(["generate"]) == 0
    assert "Code: 005924" in capsys.readouterr().out


@pytest.mark.parametrize(("code", "status"), [("287082", 0), ("999999", 1), ("oops", 2)])
def test_verify_reads_hidden_input(workspace, monkeypatch, capsys, code, status):
    assert cli.main(["setup"]) == 0
    capsys.readouterr()
    monkeypatch.setattr(cli.time, "time", lambda: 59)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: code)
    assert cli.main(["verify"]) == status
    output = capsys.readouterr()
    assert code not in output.out + output.err
    assert SECRET not in output.out + output.err


@pytest.mark.parametrize("command", ["generate", "verify"])
def test_missing_configuration(workspace, capsys, command):
    assert cli.main([command]) == 2
    assert "Run setup first" in capsys.readouterr().err


def test_failed_setup_cleans_partial_files(workspace, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise OSError("Image creation failed")

    monkeypatch.setattr(cli.qrcode, "make", fail)
    assert cli.main(["setup"]) == 2
    assert not cli.DEMO.exists()
    assert "Image creation failed" in capsys.readouterr().err


def test_private_symlink_is_rejected(workspace, tmp_path, capsys):
    target = tmp_path / "target"
    target.mkdir()
    cli.PRIVATE.symlink_to(target, target_is_directory=True)
    assert cli.main(["setup"]) == 2
    assert not (target / "demo").exists()
    assert "symbolic link" in capsys.readouterr().err


def test_module_entrypoint_in_subprocess(workspace):
    import os
    import subprocess
    import sys
    from pathlib import Path

    source_dir = Path(__file__).resolve().parents[1] / "src"
    environment = dict(os.environ, PYTHONPATH=str(source_dir))
    command = [sys.executable, "-m", "otp_authentication_lab.cli"]
    setup = subprocess.run(command + ["setup"], env=environment, capture_output=True, text=True)
    assert setup.returncode == 0
    assert "otpauth:" not in setup.stdout + setup.stderr
    generated = subprocess.run(command + ["generate"], env=environment, capture_output=True, text=True)
    assert generated.returncode == 0
    assert "Code: " in generated.stdout
    assert cli.SECRET.read_text() not in generated.stdout + generated.stderr
    repeated = subprocess.run(command + ["setup"], env=environment, capture_output=True, text=True)
    assert repeated.returncode == 2


def test_verify_rejects_noninteractive_input(workspace):
    import os
    import subprocess
    import sys
    from pathlib import Path

    cli.DEMO.mkdir(parents=True)
    cli.SECRET.write_text(SECRET)
    source_dir = Path(__file__).resolve().parents[1] / "src"
    environment = dict(os.environ, PYTHONPATH=str(source_dir))
    result = subprocess.run(
        [sys.executable, "-m", "otp_authentication_lab.cli", "verify"],
        input="999999\n",
        env=environment,
        capture_output=True,
        text=True,
        start_new_session=True,
    )
    assert result.returncode == 2
    assert "Cannot securely read code" in result.stderr
    assert "Code rejected" not in result.stdout
    assert "Code accepted" not in result.stdout


def test_verify_does_not_authenticate_after_getpass_warning(workspace, monkeypatch, capsys):
    import warnings

    cli.DEMO.mkdir(parents=True)
    cli.SECRET.write_text(SECRET)

    def insecure_input(prompt):
        warnings.warn("Cannot control echo", cli.getpass.GetPassWarning)
        return "999999"

    def unexpected_verification(*args):
        pytest.fail("Verification must not run after a getpass warning")

    monkeypatch.setattr(cli.getpass, "getpass", insecure_input)
    monkeypatch.setattr(cli, "verify_code", unexpected_verification)
    assert cli.main(["verify"]) == 2
    assert "Cannot securely read code" in capsys.readouterr().err
