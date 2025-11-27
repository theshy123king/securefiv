import struct

from securefiv.firmware_parser import FirmwareParser


def test_parses_header_and_payload():
    parser = FirmwareParser()
    payload = b"PAYLOAD"
    extra = b"\x01\x02\x03\x04"
    header_struct = struct.Struct(">4sBBH")
    header_len = header_struct.size + len(extra)
    header = header_struct.pack(b"FIV0", 1, 0b1010, header_len) + extra
    blob = header + payload

    result = parser.parse(blob)

    assert result["metadata"]["has_header"] is True
    assert result["metadata"]["payload_offset"] == header_len
    assert result["payload"] == payload
    parsed_header = result["header"]
    assert parsed_header.magic == "FIV0"
    assert parsed_header.version == 1
    assert parsed_header.flags == 0b1010
    assert parsed_header.extra == extra


def test_handles_missing_header():
    parser = FirmwareParser()
    blob = b"no header here"

    result = parser.parse(blob)

    assert result["metadata"]["has_header"] is False
    assert result["payload"] == blob
