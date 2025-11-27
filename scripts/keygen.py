"""Generate RSA or ECDSA key pairs for securefiv."""

from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def generate_keys(algo: str, key_size: int, curve: str, out_private: Path, out_public: Path) -> None:
    """Generate key pair and write PEM files."""
    algo = algo.lower()
    if algo == "rsa":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    elif algo == "ecdsa":
        curve_obj = _curve_from_name(curve)
        private_key = ec.generate_private_key(curve_obj)
    else:
        raise ValueError("Unsupported algorithm; use rsa or ecdsa.")

    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    out_private.write_bytes(private_pem)
    out_public.write_bytes(public_pem)


def _curve_from_name(name: str):
    name = name.lower()
    if name in {"p-256", "secp256r1"}:
        return ec.SECP256R1()
    if name in {"p-384", "secp384r1"}:
        return ec.SECP384R1()
    raise ValueError("Unsupported curve; use p-256 or p-384.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate RSA or ECDSA key pairs.")
    parser.add_argument("--algo", choices=["rsa", "ecdsa"], default="rsa", help="Key algorithm")
    parser.add_argument("--key-size", type=int, default=2048, help="RSA key size (bits)")
    parser.add_argument("--curve", default="p-256", help="ECDSA curve (p-256 or p-384)")
    parser.add_argument("--out-private", type=Path, default=Path("private_key.pem"), help="Output private key path")
    parser.add_argument("--out-public", type=Path, default=Path("public_key.pem"), help="Output public key path")
    args = parser.parse_args(argv)

    generate_keys(args.algo, args.key_size, args.curve, args.out_private, args.out_public)
    print(f"Wrote {args.out_private} and {args.out_public}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

