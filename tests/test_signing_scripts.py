from pathlib import Path
import struct

from securefiv.signature_verifier import SignatureVerifier
from securefiv.verification_pipeline import VerificationPipeline
from scripts.keygen import generate_keys
from scripts.sign_payload import sign_file


def _write_firmware(tmp_path: Path, payload: bytes) -> Path:
    fw_path = tmp_path / "fw.bin"
    # simple payload only; headerless for this test
    fw_path.write_bytes(payload)
    return fw_path


def test_keygen_and_sign_verify_rsa(tmp_path):
    priv_path = tmp_path / "rsa_priv.pem"
    pub_path = tmp_path / "rsa_pub.pem"
    generate_keys("rsa", 2048, "p-256", priv_path, pub_path)

    firmware = _write_firmware(tmp_path, b"payload-123")
    signature, digest_hex = sign_file(firmware, priv_path, raw_payload=True)

    verifier = SignatureVerifier()
    verify_result = verifier.verify_prehashed(digest_hex, signature, pub_path.read_bytes())
    assert verify_result.success is True
    assert verify_result.algorithm == "RSA"

    # Also verify via pipeline streaming
    pipeline_result = VerificationPipeline().run_streaming(firmware, signature, pub_path.read_bytes())
    assert pipeline_result["verified"] is True


def test_keygen_and_sign_verify_ecdsa(tmp_path):
    priv_path = tmp_path / "ecdsa_priv.pem"
    pub_path = tmp_path / "ecdsa_pub.pem"
    generate_keys("ecdsa", 2048, "p-256", priv_path, pub_path)  # key_size ignored for ecdsa

    firmware = _write_firmware(tmp_path, b"payload-456")
    signature, digest_hex = sign_file(firmware, priv_path, raw_payload=True)

    verifier = SignatureVerifier()
    verify_result = verifier.verify_prehashed(digest_hex, signature, pub_path.read_bytes())
    assert verify_result.success is True
    assert verify_result.algorithm == "ECDSA"


def test_sign_firmware_with_header_offset(tmp_path):
    priv_path = tmp_path / "rsa_priv.pem"
    pub_path = tmp_path / "rsa_pub.pem"
    generate_keys("rsa", 2048, "p-256", priv_path, pub_path)

    payload = b"payload-789"
    header_struct = struct.Struct(">4sBBH")
    extra = b"\x01\x02"
    header_len = header_struct.size + len(extra)
    header = header_struct.pack(b"FIV0", 1, 0, header_len) + extra
    blob = header + payload
    fw_path = tmp_path / "fw_header.bin"
    fw_path.write_bytes(blob)

    signature, digest_hex = sign_file(fw_path, priv_path, raw_payload=False)

    # Expect digest to match payload only (skipping header)
    assert digest_hex == VerificationPipeline().hash_engine.digest(payload)

    pipeline_result = VerificationPipeline().run_streaming(fw_path, signature, pub_path.read_bytes())
    assert pipeline_result["verified"] is True
