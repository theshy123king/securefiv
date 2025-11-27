import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from securefiv import cli


def _write_artifacts(tmp_path: Path, payload: bytes, version: int = 1, flags: int = 0):
    firmware_path = tmp_path / f"fw_v{version}.bin"
    signature_path = firmware_path.with_suffix(".bin.sig")
    pub_path = firmware_path.with_name(firmware_path.name + "_pub.pem")

    header_struct = struct.Struct(">4sBBH")
    extra = b"\x01\x02"
    header_len = header_struct.size + len(extra)
    header = header_struct.pack(b"FIV0", version, flags, header_len) + extra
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


def test_diff_text_reports_changed_fields(tmp_path, capsys):
    old_fw, old_sig, old_pub, old_payload = _write_artifacts(tmp_path, b"payload-old", version=1, flags=1)
    new_fw, new_sig, new_pub, new_payload = _write_artifacts(tmp_path, b"payload-new", version=2, flags=3)

    exit_code = cli.main(
        [
            "diff",
            str(old_fw),
            str(new_fw),
            "--old-signature",
            str(old_sig),
            "--new-signature",
            str(new_sig),
            "--old-key",
            str(old_pub),
            "--new-key",
            str(new_pub),
        ]
    )

    out = capsys.readouterr().out
    assert exit_code == 0
    assert "Changed fields:" in out
    assert "header.version" in out
    assert "digest" in out
    assert "Signature verified: True" in out


def test_diff_json_reports_changes_and_status(tmp_path, capsys):
    old_fw, old_sig, old_pub, _ = _write_artifacts(tmp_path, b"A" * 4, version=1)
    new_fw, new_sig, new_pub, _ = _write_artifacts(tmp_path, b"B" * 4, version=1)

    exit_code = cli.main(
        [
            "diff",
            str(old_fw),
            str(new_fw),
            "--old-signature",
            str(old_sig),
            "--new-signature",
            str(new_sig),
            "--old-key",
            str(old_pub),
            "--new-key",
            str(new_pub),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    report = json.loads(out)

    assert exit_code == 0
    assert report["status"] == "ok"
    assert "digest" in report["changed_fields"]
    assert report["old"]["signature_ok"] is True
    assert report["new"]["signature_ok"] is True


def test_diff_failure_on_bad_signature(tmp_path, capsys):
    old_fw, old_sig, old_pub, _ = _write_artifacts(tmp_path, b"same", version=1)
    new_fw, new_sig, new_pub, _ = _write_artifacts(tmp_path, b"same", version=1)
    # Tamper new signature
    sig_bytes = new_sig.read_bytes()
    new_sig.write_bytes(sig_bytes[:-1] + bytes([sig_bytes[-1] ^ 0xFF]))

    exit_code = cli.main(
        [
            "diff",
            str(old_fw),
            str(new_fw),
            "--old-signature",
            str(old_sig),
            "--new-signature",
            str(new_sig),
            "--old-key",
            str(old_pub),
            "--new-key",
            str(new_pub),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    report = json.loads(out)

    assert exit_code != 0
    assert report["status"] == "fail"
    assert "signature_ok" in report["changed_fields"]
    assert report["new"]["signature_ok"] is False
