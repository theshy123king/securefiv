"""Generate a sample firmware blob, SHA-256 digest, and RSA signature for testing.

By default, the signature and digest cover the payload (excluding any optional
FIV0 header) to match the verification pipeline behavior.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import NoEncryption

_MAGIC = b"FIV0"
_HEADER_STRUCT = struct.Struct(">4sBBH")


def build_firmware_blob(payload: bytes, include_header: bool, version: int, flags: int, extra: bytes) -> bytes:
    """Construct firmware blob with optional FIV0 header."""
    if not include_header:
        return payload

    header_len = _HEADER_STRUCT.size + len(extra)
    header = _HEADER_STRUCT.pack(_MAGIC, version, flags, header_len) + extra
    return header + payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Create sample firmware, signature, and key material.")
    parser.add_argument("--payload", default="Sample firmware payload", help="Payload text to embed if no payload file is provided.")
    parser.add_argument("--payload-file", type=Path, help="Path to a file to use as payload bytes.")
    parser.add_argument("--include-header", action="store_true", help="Include a FIV0 header before the payload.")
    parser.add_argument("--header-version", type=int, default=1, help="Version byte for the header when included.")
    parser.add_argument("--header-flags", type=int, default=0, help="Flags byte for the header when included (0-255).")
    parser.add_argument("--header-extra-hex", default="", help="Additional header bytes as hex string (e.g., 'aabbcc').")
    parser.add_argument("--key-size", type=int, default=2048, help="RSA key size in bits.")
    parser.add_argument("--out-firmware", type=Path, default=Path("sample_firmware.bin"), help="Output path for firmware blob.")
    parser.add_argument("--out-signature", type=Path, default=Path("sample_firmware.sig"), help="Output path for signature.")
    parser.add_argument("--out-public-key", type=Path, default=Path("sample_firmware_pub.pem"), help="Output path for public key PEM.")
    parser.add_argument(
        "--out-private-key",
        type=Path,
        default=None,
        help="Optional output path for private key PEM (unencrypted).",
    )
    args = parser.parse_args()

    payload: bytes
    if args.payload_file:
        payload = Path(args.payload_file).read_bytes()
    else:
        payload = args.payload.encode("utf-8")

    extra = bytes.fromhex(args.header_extra_hex) if args.header_extra_hex else b""
    firmware_blob = build_firmware_blob(payload, args.include_header, args.header_version, args.header_flags, extra)

    digest = hashlib.sha256(payload).hexdigest()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=args.key_size)
    public_key = private_key.public_key()

    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    args.out_firmware.write_bytes(firmware_blob)
    args.out_signature.write_bytes(signature)
    args.out_public_key.write_bytes(public_pem)
    if args.out_private_key:
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        args.out_private_key.write_bytes(private_pem)

    print(f"Wrote firmware: {args.out_firmware} ({len(firmware_blob)} bytes)")
    print(f"Wrote signature: {args.out_signature} ({len(signature)} bytes)")
    print(f"Wrote public key: {args.out_public_key}")
    if args.out_private_key:
        print(f"Wrote private key: {args.out_private_key}")
    print(f"SHA-256 digest of payload: {digest}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

