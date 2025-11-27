# securefiv

Minimal firmware integrity verification scaffold.

## Components
- `securefiv.firmware_parser` – parses firmware blobs, extracting an optional `FIV0` header and payload.
- `securefiv.hash_engine` – SHA-256 hashing utility.
- `securefiv.signature_verifier` – RSA/ECDSA verification using `cryptography`.
- `securefiv.verification_pipeline` – orchestrates parsing, hashing, and signature verification.
- CLI `fiv` – runs verification and prints a report.
Streaming: file-based verification hashes payloads in 64KB chunks to handle large firmware without loading into memory.

### End-to-end signing and verification
1. Generate keys  
   - RSA: `python scripts/keygen.py --algo rsa --key-size 2048 --out-private private_key.pem --out-public public_key.pem`  
   - ECDSA: `python scripts/keygen.py --algo ecdsa --curve p-256`
2. Sign firmware (skips header automatically):  
   - `python scripts/sign_payload.py firmware.bin private_key.pem` (writes `firmware.bin.sig`)  
   - For raw payloads without headers: add `--raw`.
3. Verify  
   - Text: `fiv firmware.bin -s firmware.bin.sig -k public_key.pem`  
   - JSON: `fiv firmware.bin -s firmware.bin.sig -k public_key.pem --json`  
   - HTML: `fiv firmware.bin -s firmware.bin.sig -k public_key.pem --html`

## CLI
```
fiv firmware.bin [-s firmware.bin.sig] [-k firmware.bin_pub.pem] [--json]
fiv firmware.bin [--html [report.html]]
fiv diff <old_firmware.bin> <new_firmware.bin> [--old-signature old.sig] [--new-signature new.sig] [--old-key old_pub.pem] [--new-key new_pub.pem] [--json]
```
Defaults:
- Signature: `firmware.bin.sig`
- Public key: `firmware.bin_pub.pem`
Add `--json` to emit a structured JSON report instead of text.
Add `--html` to write a human-readable HTML report (default path: `firmware.bin.html`).

### JSON schema
```json
{
  "firmware": "path string",
  "signature": "path string",
  "public_key": "path string",
  "digest": "hex sha256 of payload",
  "payload_size": 123,
  "signature_ok": true,
  "algorithm": "RSA or ECDSA or unknown",
  "metadata": { "raw_size": 0, "has_header": false, "payload_offset": 16 },
  "header": {
    "magic": "FIV0",
    "version": 1,
    "flags": 3,
    "header_length": 18,
    "extra_hex": "aabb"
  },
  "timestamp": null,
  "errors": []
}
```
Fields:
- `digest`: SHA-256 of the payload (header excluded)
- `signature_ok`: signature verification result
- `algorithm`: key type used for verification
- `header`: present only when a `FIV0` header is parsed; `extra_hex` contains raw extra bytes
- `timestamp`: reserved for future header timestamp parsing; null when unavailable
- `errors`: non-empty when file I/O or verification errors occur

### Diff command
- Compare two firmwares: `fiv diff old.bin new.bin` (uses defaults `old.bin.sig`, `old.bin_pub.pem`, etc).
- JSON: `fiv diff old.bin new.bin --json`
- The diff report highlights header changes, metadata flags, payload sizes, digests, and signature verification for each firmware.

Example diff JSON schema:
```json
{
  "old": { "digest": "...", "payload_size": 123, "signature_ok": true, "algorithm": "RSA", "header": { "magic": "FIV0", "version": 1, "flags": 0, "header_length": 18, "extra_hex": "aabb" }, "metadata": { "has_header": true, "payload_offset": 18, "raw_size": 141 }, "errors": [] },
  "new": { "digest": "...", "payload_size": 456, "signature_ok": false, "algorithm": "RSA", "header": { "magic": "FIV0", "version": 2, "flags": 1, "header_length": 18, "extra_hex": "ccdd" }, "metadata": { "has_header": true, "payload_offset": 18, "raw_size": 474 }, "errors": [] },
  "changed_fields": ["digest", "payload_size", "header.version", "header.flags", "signature_ok"],
  "status": "fail"
}
```

### HTML report
- Generate: `fiv firmware.bin --html` (writes `firmware.bin.html` alongside the firmware) or `fiv firmware.bin --html custom_report.html`.
- Open the generated HTML in any browser to view the verification summary (header metadata, payload size, digest, signature result, algorithm, and any errors).
- To customize styling or layout, edit `src/securefiv/templates/report.html` and reinstall/re-run as needed.

## Development
- Install dependencies: `pip install -r requirements.txt`
- Run tests: `pytest`
