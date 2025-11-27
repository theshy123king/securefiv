"""Sign payload or firmware files for securefiv."""

from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from securefiv.firmware_parser import FirmwareParser
from securefiv.hash_engine import HashEngine


def _load_private_key(path: Path):
    data = path.read_bytes()
    return serialization.load_pem_private_key(data, password=None)


def _payload_offset_for_firmware(path: Path) -> int:
    parser = FirmwareParser()
    with open(path, "rb") as fh:
        parsed = parser.parse_stream(fh)
        metadata = parsed.get("metadata", {}) if isinstance(parsed, dict) else {}
        return metadata.get("payload_offset", 0)


def sign_file(input_path: Path, private_key_path: Path, raw_payload: bool = False) -> tuple[bytes, str]:
    """Sign a file; returns (signature bytes, digest hex)."""
    priv = _load_private_key(private_key_path)

    offset = 0 if raw_payload else _payload_offset_for_firmware(input_path)

    hasher = HashEngine()
    digest_hex = hasher.digest(input_path, start_offset=offset)
    digest_bytes = bytes.fromhex(digest_hex)

    hash_alg = hashes.SHA256()
    prehashed = utils.Prehashed(hash_alg)

    if isinstance(priv, rsa.RSAPrivateKey):
        signature = priv.sign(digest_bytes, padding.PKCS1v15(), prehashed)
    elif isinstance(priv, ec.EllipticCurvePrivateKey):
        signature = priv.sign(digest_bytes, ec.ECDSA(prehashed))
    else:
        raise ValueError("Unsupported private key type.")

    return signature, digest_hex


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sign a payload or firmware file.")
    parser.add_argument("input", type=Path, help="Input payload or firmware file path.")
    parser.add_argument("private_key", type=Path, help="Private key PEM to sign with.")
    parser.add_argument(
        "-o",
        "--out",
        dest="out_path",
        type=Path,
        help="Output signature path (default: <input>.sig).",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Treat input as raw payload (do not skip firmware headers).",
    )
    args = parser.parse_args(argv)

    sig, digest_hex = sign_file(args.input, args.private_key, raw_payload=args.raw)
    out_path = args.out_path or Path(str(args.input) + ".sig")
    out_path.write_bytes(sig)

    print(f"Digest (SHA-256): {digest_hex}")
    print(f"Wrote signature: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

