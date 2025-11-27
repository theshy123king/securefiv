"""Command-line interface for securefiv."""

from __future__ import annotations

import argparse
import html
import json
from importlib import resources
from pathlib import Path
import sys
from string import Template

from .verification_pipeline import VerificationPipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fiv",
        description="Firmware integrity verification.",
    )
    subparsers = parser.add_subparsers(dest="command")

    verify_parser = subparsers.add_parser("verify", help="Verify a firmware (default).")
    _add_verify_arguments(verify_parser)

    diff_parser = subparsers.add_parser("diff", help="Diff two firmware blobs.")
    _add_diff_arguments(diff_parser)

    parser.set_defaults(command="verify")
    return parser


def _add_verify_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("firmware_path", help="Path to the firmware blob")
    parser.add_argument(
        "-s",
        "--signature",
        dest="signature_path",
        help="Path to the signature file (default: <firmware>.sig)",
    )
    parser.add_argument(
        "-k",
        "--public-key",
        dest="public_key_path",
        help="Path to the public key PEM (default: <firmware>_pub.pem)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output a JSON report instead of text.",
    )
    parser.add_argument(
        "--html",
        nargs="?",
        const="",
        metavar="PATH",
        help="Write an HTML report (default: <firmware>.html).",
    )


def _add_diff_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old_firmware", help="Path to the old firmware blob")
    parser.add_argument("new_firmware", help="Path to the new firmware blob")
    parser.add_argument("--old-signature", dest="old_signature", help="Signature for old firmware (default: <old>.sig)")
    parser.add_argument("--new-signature", dest="new_signature", help="Signature for new firmware (default: <new>.sig)")
    parser.add_argument("--old-key", dest="old_key", help="Public key PEM for old firmware (default: <old>_pub.pem)")
    parser.add_argument("--new-key", dest="new_key", help="Public key PEM for new firmware (default: <new>_pub.pem)")
    parser.add_argument("--json", action="store_true", help="Output JSON diff instead of text.")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    # Backward-compatible: default to verify when no explicit subcommand is provided.
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        parser.print_usage()
        return 1
    if argv and argv[0] not in {"verify", "diff", "-h", "--help"}:
        argv = ["verify", *argv]
    args = parser.parse_args(argv)

    if args.command == "diff":
        return _run_diff(args)
    return _run_verify(args)


def _build_report(firmware_path: Path, signature_path: Path, public_key_path: Path) -> dict[str, object]:
    """Run verification and build a report dictionary."""
    errors: list[str] = []

    def _read(path: Path, label: str) -> bytes | None:
        try:
            return path.read_bytes()
        except OSError as exc:
            errors.append(f"Error reading {label}: {exc}")
            return None

    signature = _read(signature_path, "signature")
    public_key = _read(public_key_path, "public key")

    pipeline = VerificationPipeline()
    result: dict[str, object] | None = None

    if signature is not None and public_key is not None:
        try:
            result = pipeline.run_streaming(firmware_path, signature, public_key)
        except Exception as exc:  # pragma: no cover - defensive user-facing catch
            errors.append(f"Verification error: {exc}")
        else:
            pipeline_errors = result.get("errors") if isinstance(result, dict) else None
            if isinstance(pipeline_errors, list):
                errors.extend(str(e) for e in pipeline_errors)

    parsed = result.get("parsed") if result else {}
    metadata = parsed.get("metadata", {}) if isinstance(parsed, dict) else {}
    header_obj = parsed.get("header") if isinstance(parsed, dict) else None

    header_dict = None
    if header_obj:
        header_dict = {
            "magic": header_obj.magic,
            "version": header_obj.version,
            "flags": header_obj.flags,
            "header_length": header_obj.header_length,
            "extra_hex": header_obj.extra.hex() if header_obj.extra else "",
        }

    digest = result.get("digest") if result else None
    payload_size = result.get("payload_size")
    signature_ok = bool(result.get("verified")) if result else False
    algorithm = result.get("algorithm") if result else None

    return {
        "firmware": str(firmware_path),
        "signature": str(signature_path),
        "public_key": str(public_key_path),
        "digest": digest,
        "payload_size": payload_size,
        "signature_ok": signature_ok,
        "algorithm": algorithm or "unknown",
        "metadata": metadata,
        "header": header_dict,
        "timestamp": metadata.get("timestamp") if isinstance(metadata, dict) else None,
        "errors": errors,
    }


def _run_verify(args: argparse.Namespace) -> int:
    firmware_path = Path(args.firmware_path)
    signature_path = Path(args.signature_path) if args.signature_path else Path(str(firmware_path) + ".sig")
    public_key_path = (
        Path(args.public_key_path) if args.public_key_path else Path(f"{firmware_path}_pub.pem")
    )
    html_path: Path | None
    if getattr(args, "html", None) is None:
        html_path = None
    else:
        html_path = Path(args.html) if args.html else Path(str(firmware_path) + ".html")

    report = _build_report(firmware_path, signature_path, public_key_path)
    errors = report.get("errors") or []
    header_dict = report.get("header")
    metadata = report.get("metadata", {}) if isinstance(report, dict) else {}

    exit_status = 0 if not errors and report.get("signature_ok") else 1

    if html_path:
        _write_html_report(report, html_path)
        if errors:
            for err in errors:
                print(err, file=sys.stderr)

    if errors and not html_path and not getattr(args, "json", False):
        for err in errors:
            print(err, file=sys.stderr)

    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return exit_status

    print("Firmware Verification Report")
    print("============================")
    print(f"Firmware: {report.get('firmware')}")
    print(f"Signature: {report.get('signature')}")
    print(f"Public key: {report.get('public_key')}")
    print()
    print(f"Payload SHA-256: {report.get('digest')}")
    print(f"Signature verified: {report.get('signature_ok')}")
    print(f"Key algorithm: {report.get('algorithm')}")

    print("\nHeader")
    if header_dict:
        print(f"  Magic: {header_dict['magic']}")
        print(f"  Version: {header_dict['version']}")
        print(f"  Flags: {header_dict['flags']}")
        print(f"  Header length: {header_dict['header_length']}")
        if header_dict["extra_hex"]:
            print(f"  Extra (hex): {header_dict['extra_hex']}")
    else:
        print("  (none detected)")

    print("\nMetadata")
    print(f"  Raw size: {metadata.get('raw_size')}")
    print(f"  Has header: {metadata.get('has_header')}")
    if "payload_offset" in metadata:
        print(f"  Payload offset: {metadata.get('payload_offset')}")

    return exit_status


def _run_diff(args: argparse.Namespace) -> int:
    old_fw = Path(args.old_firmware)
    new_fw = Path(args.new_firmware)
    old_sig = Path(args.old_signature) if args.old_signature else Path(str(old_fw) + ".sig")
    new_sig = Path(args.new_signature) if args.new_signature else Path(str(new_fw) + ".sig")
    old_key = Path(args.old_key) if args.old_key else Path(f"{old_fw}_pub.pem")
    new_key = Path(args.new_key) if args.new_key else Path(f"{new_fw}_pub.pem")

    old_report = _build_report(old_fw, old_sig, old_key)
    new_report = _build_report(new_fw, new_sig, new_key)

    changed_fields = _diff_fields(old_report, new_report)
    status = "ok"
    if (old_report.get("errors") or new_report.get("errors") or not old_report.get("signature_ok") or not new_report.get("signature_ok")):
        status = "fail"

    diff_report = {
        "old": old_report,
        "new": new_report,
        "changed_fields": changed_fields,
        "status": status,
    }

    exit_status = 0 if status == "ok" else 1

    if getattr(args, "json", False):
        print(json.dumps(diff_report, indent=2))
        return exit_status

    print("Firmware Diff Report")
    print("====================")
    print(f"Status: {status}")
    print("\nOld firmware:")
    _print_report_summary(old_report)
    print("\nNew firmware:")
    _print_report_summary(new_report)
    print("\nChanged fields:")
    if changed_fields:
        for field in changed_fields:
            print(f"  - {field}")
    else:
        print("  (none)")

    return exit_status


def _print_report_summary(report: dict[str, object]) -> None:
    header = report.get("header") or {}
    metadata = report.get("metadata") or {}
    print(f"  Firmware: {report.get('firmware')}")
    print(f"  Signature: {report.get('signature')}")
    print(f"  Public key: {report.get('public_key')}")
    print(f"  Payload size: {report.get('payload_size')}")
    print(f"  Payload SHA-256: {report.get('digest')}")
    print(f"  Signature verified: {report.get('signature_ok')} (algo: {report.get('algorithm')})")
    print("  Header:")
    if header:
        print(f"    Magic: {header.get('magic')}")
        print(f"    Version: {header.get('version')}")
        print(f"    Flags: {header.get('flags')}")
        print(f"    Header length: {header.get('header_length')}")
        if header.get("extra_hex"):
            print(f"    Extra (hex): {header.get('extra_hex')}")
    else:
        print("    (none detected)")
    print("  Metadata:")
    print(f"    Raw size: {metadata.get('raw_size')}")
    print(f"    Has header: {metadata.get('has_header')}")
    if "payload_offset" in metadata:
        print(f"    Payload offset: {metadata.get('payload_offset')}")
    if report.get("errors"):
        print("  Errors:")
        for err in report["errors"]:
            print(f"    - {err}")


def _diff_fields(old: dict[str, object], new: dict[str, object]) -> list[str]:
    fields = []

    def add_if_diff(name: str, a, b):
        if a != b:
            fields.append(name)

    add_if_diff("digest", old.get("digest"), new.get("digest"))
    add_if_diff("payload_size", old.get("payload_size"), new.get("payload_size"))
    add_if_diff("signature_ok", old.get("signature_ok"), new.get("signature_ok"))
    add_if_diff("algorithm", old.get("algorithm"), new.get("algorithm"))

    old_meta = old.get("metadata") or {}
    new_meta = new.get("metadata") or {}
    add_if_diff("metadata.has_header", old_meta.get("has_header"), new_meta.get("has_header"))
    add_if_diff("metadata.payload_offset", old_meta.get("payload_offset"), new_meta.get("payload_offset"))
    add_if_diff("metadata.raw_size", old_meta.get("raw_size"), new_meta.get("raw_size"))

    old_header = old.get("header") or {}
    new_header = new.get("header") or {}
    add_if_diff("header.magic", old_header.get("magic"), new_header.get("magic"))
    add_if_diff("header.version", old_header.get("version"), new_header.get("version"))
    add_if_diff("header.flags", old_header.get("flags"), new_header.get("flags"))
    add_if_diff("header.header_length", old_header.get("header_length"), new_header.get("header_length"))
    add_if_diff("header.extra_hex", old_header.get("extra_hex"), new_header.get("extra_hex"))

    return fields


def _write_html_report(report: dict[str, object], output_path: Path) -> None:
    """Render and write the HTML report from the report dictionary."""
    try:
        template_text = resources.files("securefiv.templates").joinpath("report.html").read_text(encoding="utf-8")
    except AttributeError:  # Python <3.9 compatibility
        template_text = resources.read_text("securefiv.templates", "report.html", encoding="utf-8")
    template = Template(template_text)

    def esc(val: object) -> str:
        return html.escape("" if val is None else str(val))

    signature_badge = (
        '<span class="badge ok">PASS</span>' if report.get("signature_ok") else '<span class="badge fail">FAIL</span>'
    )

    header_block = "<p>No header detected.</p>"
    header = report.get("header") or {}
    if header:
        header_block = (
            "<table>"
            f"<tr><th>Magic</th><td class=\"value\">{esc(header.get('magic'))}</td></tr>"
            f"<tr><th>Version</th><td class=\"value\">{esc(header.get('version'))}</td></tr>"
            f"<tr><th>Flags</th><td class=\"value\">{esc(header.get('flags'))}</td></tr>"
            f"<tr><th>Header length</th><td class=\"value\">{esc(header.get('header_length'))}</td></tr>"
            f"<tr><th>Extra (hex)</th><td class=\"value\">{esc(header.get('extra_hex'))}</td></tr>"
            "</table>"
        )

    metadata = report.get("metadata") or {}
    metadata_block = (
        "<table>"
        f"<tr><th>Raw size</th><td class=\"value\">{esc(metadata.get('raw_size'))}</td></tr>"
        f"<tr><th>Has header</th><td class=\"value\">{esc(metadata.get('has_header'))}</td></tr>"
        f"<tr><th>Payload offset</th><td class=\"value\">{esc(metadata.get('payload_offset'))}</td></tr>"
        f"<tr><th>Timestamp</th><td class=\"value\">{esc(report.get('timestamp'))}</td></tr>"
        "</table>"
    )

    errors = report.get("errors") or []
    errors_block = "<p>No errors reported.</p>"
    if errors:
        items = "".join(f"<li class=\"value\">{esc(e)}</li>" for e in errors)
        errors_block = f"<ul>{items}</ul>"

    rendered = template.safe_substitute(
        firmware=esc(report.get("firmware")),
        signature_badge=signature_badge,
        algorithm=esc(report.get("algorithm")),
        digest=esc(report.get("digest")),
        payload_size=esc(report.get("payload_size")),
        header_block=header_block,
        metadata_block=metadata_block,
        errors_block=errors_block,
    )

    output_path.write_text(rendered, encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
