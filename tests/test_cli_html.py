import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from securefiv import cli


def _write_artifacts(tmp_path: Path, payload: bytes, with_header: bool = True):
    firmware_path = tmp_path / "fw.bin"
    signature_path = tmp_path / "fw.bin.sig"
    pub_path = tmp_path / "fw.bin_pub.pem"

    blob = payload
    if with_header:
        header_struct = struct.Struct(">4sBBH")
        extra = b"\x01\x02"
        header_len = header_struct.size + len(extra)
        header = header_struct.pack(b"FIV0", 1, 0b11, header_len) + extra
        blob = header + payload

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    firmware_path.write_bytes(blob)
    signature_path.write_bytes(signature)
    pub_path.write_bytes(pub_pem)

    return firmware_path, signature_path, pub_path, payload


def test_cli_html_creates_report(tmp_path):
    firmware_path, signature_path, pub_path, payload = _write_artifacts(tmp_path, b"payload-data")
    expected_digest = "4878649abe08d9faaa6f7b948502e4144ec4fb1859e108f6367d65254c7b983c"
    html_path = firmware_path.with_suffix(firmware_path.suffix + ".html")

    exit_code = cli.main(
        [
            str(firmware_path),
            "-s",
            str(signature_path),
            "-k",
            str(pub_path),
            "--html",
        ]
    )

    assert exit_code == 0
    assert html_path.exists()
    content = html_path.read_text()
    assert "Firmware Verification Report" in content
    assert expected_digest in content
    assert "PASS" in content
    assert "RSA" in content


def test_cli_html_failure_nonzero_and_marks_fail(tmp_path):
    firmware_path, signature_path, pub_path, payload = _write_artifacts(tmp_path, b"payload-data")
    html_path = firmware_path.with_suffix(firmware_path.suffix + ".html")

    signature_bytes = signature_path.read_bytes()
    signature_path.write_bytes(signature_bytes[:-1] + bytes([signature_bytes[-1] ^ 0xFF]))

    exit_code = cli.main(
        [
            str(firmware_path),
            "-s",
            str(signature_path),
            "-k",
            str(pub_path),
            "--html",
        ]
    )

    assert exit_code != 0
    assert html_path.exists()
    content = html_path.read_text()
    assert "FAIL" in content
