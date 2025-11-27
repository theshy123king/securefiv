"""Stub module for orchestrating firmware verification."""

from __future__ import annotations

from pathlib import Path

from .firmware_parser import FirmwareParser
from .hash_engine import HashEngine
from .signature_verifier import SignatureVerifier


class VerificationPipeline:
    """Coordinates parsing, hashing, and signature verification."""

    def __init__(
        self,
        parser: FirmwareParser | None = None,
        hash_engine: HashEngine | None = None,
        verifier: SignatureVerifier | None = None,
    ) -> None:
        self.parser = parser or FirmwareParser()
        self.hash_engine = hash_engine or HashEngine()
        self.verifier = verifier or SignatureVerifier()

    def run(self, blob: bytes, signature: bytes, public_key: bytes) -> dict[str, object]:
        """Run the verification pipeline and return a structured result."""
        parsed = self.parser.parse(blob)
        payload = parsed.get("payload", blob)

        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("Parsed payload must be bytes.")

        digest = self.hash_engine.digest(payload)
        verification = self.verifier.verify_prehashed(digest, signature, public_key)

        return {
            "parsed": parsed,
            "payload_size": len(payload),
            "digest": digest,
            "verified": verification.success,
            "algorithm": verification.algorithm,
            "errors": [],
        }

    def run_streaming(self, firmware_path: str | Path, signature: bytes, public_key: bytes) -> dict[str, object]:
        """Run verification using streaming hash for firmware on disk."""
        firmware_path = Path(firmware_path)
        errors: list[str] = []

        try:
            with open(firmware_path, "rb") as fh:
                parsed = self.parser.parse_stream(fh)
        except OSError as exc:
            errors.append(f"Error reading firmware: {exc}")
            parsed = {"metadata": {}}

        metadata = parsed.get("metadata", {}) if isinstance(parsed, dict) else {}
        payload_offset = metadata.get("payload_offset", 0) if isinstance(metadata, dict) else 0
        digest = None

        try:
            digest = self.hash_engine.digest(firmware_path, start_offset=payload_offset)
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(f"Hash error: {exc}")

        verification = None
        if digest is not None:
            try:
                verification = self.verifier.verify_prehashed(digest, signature, public_key)
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(f"Verification error: {exc}")
        if verification is None:
            from .signature_verifier import VerificationResult

            verification = VerificationResult(False, "unknown")

        payload_size = None
        if parsed and isinstance(metadata, dict):
            raw_size = metadata.get("raw_size")
            if raw_size is not None:
                payload_size = raw_size - payload_offset if raw_size >= payload_offset else None

        result = {
            "parsed": parsed,
            "payload_size": payload_size,
            "digest": digest,
            "verified": verification.success if verification else False,
            "algorithm": verification.algorithm if verification else "unknown",
            "errors": errors,
        }
        return result
