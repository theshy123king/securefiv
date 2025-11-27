import struct
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from securefiv.verification_pipeline import VerificationPipeline


def _build_blob(payload: bytes) -> bytes:
    header_struct = struct.Struct(">4sBBH")
    extra = b"\xAA\xBB"
    header_len = header_struct.size + len(extra)
    header = header_struct.pack(b"FIV0", 1, 0, header_len) + extra
    return header + payload


def test_pipeline_parses_hashes_and_verifies_signature():
    payload = b"payload-data"
    blob = _build_blob(payload)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())

    pipeline = VerificationPipeline()
    result = pipeline.run(blob, signature, public_pem)

    assert result["parsed"]["metadata"]["has_header"] is True
    assert result["parsed"]["payload"] == payload
    assert result["digest"] == "4878649abe08d9faaa6f7b948502e4144ec4fb1859e108f6367d65254c7b983c"
    assert result["verified"] is True
    assert result["algorithm"] == "RSA"
    assert result["payload_size"] == len(payload)


def test_pipeline_streaming_from_disk(tmp_path):
    payload = b"payload-data" * 10000  # larger payload for streaming path
    blob = _build_blob(payload)
    fw_path = tmp_path / "fw.bin"
    fw_path.write_bytes(blob)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())

    pipeline = VerificationPipeline()
    result = pipeline.run_streaming(fw_path, signature, public_pem)

    assert result["verified"] is True
    assert result["algorithm"] == "RSA"
    assert result["payload_size"] == len(payload)
    assert result["digest"] == hashlib.sha256(payload).hexdigest()
    assert result["parsed"]["metadata"]["has_header"] is True
