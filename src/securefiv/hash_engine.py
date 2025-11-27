"""Hashing operations for firmware blobs."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO, Final


class HashEngine:
    """Computes hashes over firmware data."""

    _DEFAULT_ALGORITHM: Final[str] = "sha256"

    def digest(
        self,
        data: bytes | bytearray | memoryview | str | Path | BinaryIO,
        algorithm: str = "sha256",
        *,
        chunk_size: int = 65536,
        start_offset: int = 0,
    ) -> str:
        """Compute a hexadecimal digest for the given data.

        Supports in-memory bytes as well as file paths or file-like objects.
        For file inputs, reads in chunks to avoid loading the entire payload
        into memory. ``start_offset`` skips an initial portion (e.g., headers).
        """
        algo = algorithm.lower() if algorithm else self._DEFAULT_ALGORITHM

        if algo != "sha256":
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        hasher = hashlib.sha256()

        if isinstance(data, (bytes, bytearray, memoryview)):
            hasher.update(data)
            return hasher.hexdigest()

        if isinstance(data, (str, Path)):
            with open(data, "rb") as file_obj:
                self._digest_stream(hasher, file_obj, chunk_size, start_offset)
                return hasher.hexdigest()

        if hasattr(data, "read"):
            self._digest_stream(hasher, data, chunk_size, start_offset)
            return hasher.hexdigest()

        raise TypeError("Unsupported data type for digest.")

    def _digest_stream(
        self, hasher: "hashlib._Hash", stream: BinaryIO, chunk_size: int, start_offset: int
    ) -> None:
        if start_offset:
            if stream.seekable():
                stream.seek(start_offset)
            else:
                # Consume bytes until offset reached.
                to_skip = start_offset
                while to_skip > 0:
                    chunk = stream.read(min(chunk_size, to_skip))
                    if not chunk:
                        break
                    to_skip -= len(chunk)

        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
