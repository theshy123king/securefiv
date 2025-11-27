import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from securefiv.signature_verifier import SignatureVerifier
from securefiv.hash_engine import HashEngine


@pytest.fixture
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_pem


@pytest.fixture
def ecdsa_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_pem


def test_rsa_verification_succeeds(rsa_keypair):
    private_key, public_pem = rsa_keypair
    payload = b"firmware"
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())

    verifier = SignatureVerifier()
    result = verifier.verify(payload, signature, public_pem)
    assert result.success is True
    assert result.algorithm == "RSA"


def test_rsa_verification_fails_on_tampered_signature(rsa_keypair):
    private_key, public_pem = rsa_keypair
    payload = b"firmware"
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    bad_signature = signature[:-1] + bytes([signature[-1] ^ 0xFF])

    verifier = SignatureVerifier()
    result = verifier.verify(payload, bad_signature, public_pem)
    assert result.success is False
    assert result.algorithm == "RSA"


def test_ecdsa_verification_succeeds(ecdsa_keypair):
    private_key, public_pem = ecdsa_keypair
    payload = b"firmware"
    signature = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))

    verifier = SignatureVerifier()
    result = verifier.verify(payload, signature, public_pem)
    assert result.success is True
    assert result.algorithm == "ECDSA"


def test_prehashed_verification_with_hash_engine(rsa_keypair):
    private_key, public_pem = rsa_keypair
    payload = b"large payload data"
    digest_hex = HashEngine().digest(payload)
    digest_bytes = bytes.fromhex(digest_hex)
    signature = private_key.sign(digest_bytes, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))

    verifier = SignatureVerifier()
    result = verifier.verify_prehashed(digest_hex, signature, public_pem)
    assert result.success is True
    assert result.algorithm == "RSA"
