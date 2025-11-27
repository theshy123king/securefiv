"""Signature verification for firmware payloads."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of signature verification."""

    success: bool
    algorithm: str


class SignatureVerifier:
    """Verifies firmware signatures."""

    def __init__(self, hash_algorithm: hashes.HashAlgorithm | None = None) -> None:
        self.hash_algorithm = hash_algorithm or hashes.SHA256()

    def _load_public_key(self, public_key: bytes):
        """Load a public key from PEM or DER bytes."""
        for loader in (serialization.load_pem_public_key, serialization.load_der_public_key):
            try:
                return loader(public_key)
            except ValueError:
                continue
        raise ValueError("Unsupported public key encoding.")

    def verify(self, payload: bytes, signature: bytes, public_key: bytes) -> VerificationResult:
        """Verify payload signature against the provided public key."""
        key = self._load_public_key(public_key)
        algorithm = "unknown"

        try:
            if isinstance(key, rsa.RSAPublicKey):
                algorithm = "RSA"
                key.verify(signature, payload, padding.PKCS1v15(), self.hash_algorithm)
            elif isinstance(key, ec.EllipticCurvePublicKey):
                algorithm = "ECDSA"
                key.verify(signature, payload, ec.ECDSA(self.hash_algorithm))
            else:
                raise ValueError("Unsupported public key type.")
        except InvalidSignature:
            return VerificationResult(False, algorithm)

        return VerificationResult(True, algorithm)

    def verify_prehashed(self, digest_hex: str, signature: bytes, public_key: bytes) -> VerificationResult:
        """Verify a precomputed digest (hex-encoded) against a signature."""
        key = self._load_public_key(public_key)
        algorithm = "unknown"
        digest_bytes = bytes.fromhex(digest_hex)
        prehashed = utils.Prehashed(self.hash_algorithm)

        try:
            if isinstance(key, rsa.RSAPublicKey):
                algorithm = "RSA"
                key.verify(signature, digest_bytes, padding.PKCS1v15(), prehashed)
            elif isinstance(key, ec.EllipticCurvePublicKey):
                algorithm = "ECDSA"
                key.verify(signature, digest_bytes, ec.ECDSA(prehashed))
            else:
                raise ValueError("Unsupported public key type.")
        except InvalidSignature:
            return VerificationResult(False, algorithm)

        return VerificationResult(True, algorithm)
