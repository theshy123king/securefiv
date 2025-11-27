"""FastAPI web service exposing firmware verification."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any, BinaryIO

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from securefiv.firmware_parser import FirmwareParser
from securefiv.hash_engine import HashEngine
from securefiv.signature_verifier import SignatureVerifier
from securefiv.verification_pipeline import VerificationPipeline

app = FastAPI(title="securefiv", version="0.0.0")


def _build_report_from_bytes(
    firmware_bytes: bytes,
    signature_bytes: bytes,
    public_key_bytes: bytes,
    firmware_name: str = "firmware",
) -> dict[str, Any]:
    """Run verification on in-memory bytes and return report payload."""
    errors: list[str] = []
    pipeline = VerificationPipeline()
    result: dict[str, object] | None = None

    try:
        result = pipeline.run(firmware_bytes, signature_bytes, public_key_bytes)
    except Exception as exc:  # pragma: no cover - defensive user-facing catch
        errors.append(f"Verification error: {exc}")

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
    payload_size = result.get("payload_size") if result else (len(firmware_bytes) if firmware_bytes else None)
    signature_ok = bool(result.get("verified")) if result else False
    algorithm = (result.get("algorithm") if result else None) or "unknown"
    pipeline_errors = result.get("errors") if isinstance(result, dict) else None
    if isinstance(pipeline_errors, list):
        errors.extend(str(e) for e in pipeline_errors)

    return {
        "firmware": firmware_name,
        "signature": "uploaded",
        "public_key": "uploaded",
        "digest": digest,
        "payload_size": payload_size,
        "signature_ok": signature_ok,
        "algorithm": algorithm,
        "metadata": metadata,
        "header": header_dict,
        "timestamp": metadata.get("timestamp") if isinstance(metadata, dict) else None,
        "errors": errors,
    }


def _build_report_from_stream(
    firmware_file: BinaryIO,
    signature_bytes: bytes,
    public_key_bytes: bytes,
    firmware_name: str = "firmware",
) -> dict[str, Any]:
    """Run verification on a file-like object using streaming hash."""
    errors: list[str] = []
    parser = FirmwareParser()

    try:
        parsed = parser.parse_stream(firmware_file)
    except Exception as exc:  # pragma: no cover - defensive
        parsed = {"metadata": {}}
        errors.append(f"Parse error: {exc}")

    metadata = parsed.get("metadata", {}) if isinstance(parsed, dict) else {}
    payload_offset = metadata.get("payload_offset", 0) if isinstance(metadata, dict) else 0

    hash_engine = HashEngine()
    digest = None
    try:
        if hasattr(firmware_file, "seek"):
            firmware_file.seek(0)
        digest = hash_engine.digest(firmware_file, start_offset=payload_offset)
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"Hash error: {exc}")

    verifier = SignatureVerifier()
    verification = None
    if digest is not None:
        try:
            verification = verifier.verify_prehashed(digest, signature_bytes, public_key_bytes)
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(f"Verification error: {exc}")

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

    raw_size = metadata.get("raw_size") if isinstance(metadata, dict) else None
    payload_size = None
    if raw_size is not None:
        payload_size = raw_size - payload_offset if raw_size >= payload_offset else None

    return {
        "firmware": firmware_name,
        "signature": "uploaded",
        "public_key": "uploaded",
        "digest": digest,
        "payload_size": payload_size,
        "signature_ok": bool(verification.success) if verification else False,
        "algorithm": verification.algorithm if verification else "unknown",
        "metadata": metadata,
        "header": header_dict,
        "timestamp": metadata.get("timestamp") if isinstance(metadata, dict) else None,
        "errors": errors,
    }


@app.get("/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok"}


@app.post("/verify")
async def verify(
    firmware: UploadFile = File(...),
    signature: UploadFile = File(...),
    public_key: UploadFile = File(...),
) -> JSONResponse:
    """Verify firmware via multipart upload."""
    missing = [name for name, f in (("firmware", firmware), ("signature", signature), ("public_key", public_key)) if f is None]
    if missing:
        raise HTTPException(status_code=400, detail=f"Missing file fields: {', '.join(missing)}")

    signature_bytes = await signature.read()
    public_key_bytes = await public_key.read()

    if hasattr(firmware.file, "seek"):
        firmware.file.seek(0)
    report = _build_report_from_stream(
        firmware.file,
        signature_bytes,
        public_key_bytes,
        firmware_name=firmware.filename or "firmware",
    )

    status_code = 200 if not report["errors"] and report["signature_ok"] else 400
    return JSONResponse(report, status_code=status_code)


def save_report_to_html(report: dict[str, Any], path: Path) -> None:
    """Utility to convert report to HTML similar to CLI output."""
    badge = '<span class="badge ok">PASS</span>' if report.get("signature_ok") else '<span class="badge fail">FAIL</span>'

    header = report.get("header") or {}
    header_block = "<p>No header detected.</p>"
    if header:
        header_block = (
            "<ul>"
            f"<li>Magic: {html.escape(str(header.get('magic')))}</li>"
            f"<li>Version: {html.escape(str(header.get('version')))}</li>"
            f"<li>Flags: {html.escape(str(header.get('flags')))}</li>"
            f"<li>Header length: {html.escape(str(header.get('header_length')))}</li>"
            f"<li>Extra (hex): {html.escape(str(header.get('extra_hex')))}</li>"
            "</ul>"
        )

    metadata = report.get("metadata") or {}
    errors = report.get("errors") or []
    errors_block = "<p>No errors reported.</p>" if not errors else "<ul>" + "".join(
        f"<li>{html.escape(str(e))}</li>" for e in errors
    ) + "</ul>"

    html_body = f"""
    <html><body>
    <h2>Firmware Verification Report</h2>
    <p>Firmware: {html.escape(str(report.get("firmware")))}</p>
    <p>Signature: {html.escape(str(report.get("signature")))}</p>
    <p>Public key: {html.escape(str(report.get("public_key")))}</p>
    <p>Signature verified: {badge}</p>
    <p>Algorithm: {html.escape(str(report.get("algorithm")))}</p>
    <p>Payload SHA-256: {html.escape(str(report.get("digest")))}</p>
    <p>Payload size: {html.escape(str(report.get("payload_size")))}</p>
    <h3>Header</h3>
    {header_block}
    <h3>Metadata</h3>
    <ul>
      <li>Raw size: {html.escape(str(metadata.get("raw_size")))}</li>
      <li>Has header: {html.escape(str(metadata.get("has_header")))}</li>
      <li>Payload offset: {html.escape(str(metadata.get("payload_offset")))}</li>
      <li>Timestamp: {html.escape(str(report.get("timestamp")))}</li>
    </ul>
    <h3>Errors</h3>
    {errors_block}
    </body></html>
    """
    path.write_text(html_body, encoding="utf-8")
