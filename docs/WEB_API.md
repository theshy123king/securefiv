# securefiv Web API

FastAPI service for firmware verification.

## Run the service
```bash
uvicorn securefiv.webapp.app:app --reload
```

## Endpoints

### Health
- `GET /health` → `{"status": "ok"}`

### Verify
- `POST /verify` (multipart/form-data)
  - `firmware`: firmware blob file
  - `signature`: signature file
  - `public_key`: public key PEM file

#### Example (curl)
```bash
curl -X POST http://localhost:8000/verify \
  -F "firmware=@sample_firmware.bin" \
  -F "signature=@sample_firmware.sig" \
  -F "public_key=@sample_firmware_pub.pem"
```

#### Response schema (JSON)
```json
{
  "firmware": "filename",
  "signature": "uploaded",
  "public_key": "uploaded",
  "digest": "hex sha256 of payload",
  "payload_size": 123,
  "signature_ok": true,
  "algorithm": "RSA or ECDSA",
  "metadata": { "raw_size": 0, "has_header": false, "payload_offset": 16 },
  "header": {
    "magic": "FIV0",
    "version": 1,
    "flags": 0,
    "header_length": 18,
    "extra_hex": "aabb"
  },
  "timestamp": null,
  "errors": []
}
```
- HTTP 200 when verification passes and no errors.
- HTTP 400 when signatures fail, files are missing, or parsing/verification errors occur (response body still follows schema with `signature_ok: false` and `errors` populated when applicable).

## Notes
- The payload digest covers the payload bytes (header excluded).
- Header fields appear only when a `FIV0` header is parsed.
- Customize or extend server behavior inside `src/securefiv/webapp/app.py`.
