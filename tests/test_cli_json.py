import json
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


def test_cli_json_success(tmp_path, capsys):
    firmware_path, signature_path, pub_path, payload = _write_artifacts(tmp_path, b"payload-data")

    exit_code = cli.main(
        [
            str(firmware_path),
            "-s",
            str(signature_path),
            "-k",
            str(pub_path),
            "--json",
        ]
    )

    out = capsys.readouterr().out
    report = json.loads(out)

    assert exit_code == 0
    assert report["signature_ok"] is True
    assert report["algorithm"] == "RSA"
    assert report["digest"] == "4878649abe08d9faaa6f7b948502e4144ec4fb1859e108f6367d65254c7b983c"
    assert report["payload_size"] == len(payload)
    assert report["header"]["magic"] == "FIV0"
    assert report["metadata"]["has_header"] is True
    assert report["errors"] == []


def test_cli_json_failure_returns_nonzero(tmp_path, capsys):
    firmware_path, signature_path, pub_path, payload = _write_artifacts(tmp_path, b"payload-data")
    # Tamper with signature
    signature_bytes = signature_path.read_bytes()
    signature_path.write_bytes(signature_bytes[:-1] + bytes([signature_bytes[-1] ^ 0xFF]))

    exit_code = cli.main(
        [
            str(firmware_path),
            "-s",
            str(signature_path),
            "-k",
            str(pub_path),
            "--json",
        ]
    )

    out = capsys.readouterr().out
    report = json.loads(out)

    assert exit_code != 0
    assert report["signature_ok"] is False
    assert report["errors"] == []
