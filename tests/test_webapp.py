import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from securefiv.webapp.app import app


client = TestClient(app)


def _firmware_blob(payload: bytes, version: int = 1, flags: int = 0):
    header_struct = struct.Struct(">4sBBH")
    extra = b"\x01\x02"
    header_len = header_struct.size + len(extra)
    header = header_struct.pack(b"FIV0", version, flags, header_len) + extra
    return header + payload


def _key_and_signature(payload: bytes):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return signature, public_pem


def test_health():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_verify_success():
    payload = b"payload-data"
    blob = _firmware_blob(payload)
    signature, public_pem = _key_and_signature(payload)

    files = {
        "firmware": ("fw.bin", blob, "application/octet-stream"),
        "signature": ("fw.bin.sig", signature, "application/octet-stream"),
        "public_key": ("fw.bin_pub.pem", public_pem, "application/x-pem-file"),
    }
    res = client.post("/verify", files=files)

    body = res.json()
    assert res.status_code == 200
    assert body["signature_ok"] is True
    assert body["algorithm"] == "RSA"
    assert body["digest"] == "4878649abe08d9faaa6f7b948502e4144ec4fb1859e108f6367d65254c7b983c"
    assert body["metadata"]["has_header"] is True
    assert body["header"]["magic"] == "FIV0"


def test_verify_bad_signature_returns_400():
    payload = b"payload-data"
    blob = _firmware_blob(payload)
    signature, public_pem = _key_and_signature(payload)
    bad_signature = signature[:-1] + bytes([signature[-1] ^ 0xFF])

    files = {
        "firmware": ("fw.bin", blob, "application/octet-stream"),
        "signature": ("fw.bin.sig", bad_signature, "application/octet-stream"),
        "public_key": ("fw.bin_pub.pem", public_pem, "application/x-pem-file"),
    }
    res = client.post("/verify", files=files)

    body = res.json()
    assert res.status_code == 400
    assert body["signature_ok"] is False
