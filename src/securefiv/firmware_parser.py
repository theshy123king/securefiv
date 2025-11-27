"""Firmware parsing utilities."""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from typing import Final, BinaryIO


@dataclass(frozen=True)
class ParsedHeader:
    """Represents a lightweight parsed firmware header."""

    magic: str
    version: int
    flags: int
    header_length: int
    extra: bytes

class FirmwareParser:
    """Parses firmware blobs into structured data."""

    _MAGIC: Final[bytes] = b"FIV0"
    _HEADER_STRUCT: Final[struct.Struct] = struct.Struct(">4sBBH")

    def parse(self, blob: bytes) -> dict[str, object]:
        """Parse a firmware blob and extract optional header metadata.

        If the blob begins with the magic string ``FIV0`` and contains a header
        length value, the parser will extract the header fields and return the
        remaining bytes as payload. Otherwise, the full blob is treated as
        payload.
        """
        metadata = {
            "raw_size": len(blob),
            "has_header": False,
        }

        if len(blob) < self._HEADER_STRUCT.size:
            return {"payload": blob, "metadata": metadata}

        magic, version, flags, header_length = self._HEADER_STRUCT.unpack_from(blob)
        header = None

        if (
            magic == self._MAGIC
            and header_length >= self._HEADER_STRUCT.size
            and header_length <= len(blob)
        ):
            header_bytes = blob[:header_length]
            header = ParsedHeader(
                magic=magic.decode("ascii", errors="replace"),
                version=version,
                flags=flags,
                header_length=header_length,
                extra=header_bytes[self._HEADER_STRUCT.size :],
            )
            metadata["has_header"] = True
            metadata["payload_offset"] = header_length

        payload = blob[header_length:] if header else blob

        result: dict[str, object] = {"payload": payload, "metadata": metadata}
        if header:
            result["header"] = header

        return result

    def parse_stream(self, stream: BinaryIO) -> dict[str, object]:
        """Parse firmware metadata from a binary stream without loading payload.

        Returns the same structure as ``parse`` but omits payload bytes to
        avoid loading large firmware into memory.
        """
        metadata = {
            "raw_size": None,
            "has_header": False,
        }

        start_pos = stream.tell()
        raw_size = None
        if stream.seekable():
            stream.seek(0, io.SEEK_END)
            raw_size = stream.tell()
            stream.seek(0)
            metadata["raw_size"] = raw_size

        header = None
        payload_offset = 0

        header_bytes = stream.read(self._HEADER_STRUCT.size)
        if len(header_bytes) == self._HEADER_STRUCT.size:
            magic, version, flags, header_length = self._HEADER_STRUCT.unpack(header_bytes)
            if (
                magic == self._MAGIC
                and header_length >= self._HEADER_STRUCT.size
                and (raw_size is None or header_length <= raw_size)
            ):
                extra_len = header_length - self._HEADER_STRUCT.size
                extra = stream.read(extra_len) if extra_len > 0 else b""
                header = ParsedHeader(
                    magic=magic.decode("ascii", errors="replace"),
                    version=version,
                    flags=flags,
                    header_length=header_length,
                    extra=extra,
                )
                payload_offset = header_length
                metadata["has_header"] = True
                metadata["payload_offset"] = header_length

        # Reset to start for callers who re-use the stream.
        if stream.seekable():
            stream.seek(start_pos)

        result: dict[str, object] = {"metadata": metadata}
        if header:
            result["header"] = header
        return result
