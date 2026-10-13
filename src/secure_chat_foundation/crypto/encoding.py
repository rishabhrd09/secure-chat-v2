"""Small encoding helpers shared by the client and API schemas."""

from __future__ import annotations

import base64
import binascii


class EncodingError(ValueError):
    """Raised when a value is not valid canonical Base64."""


def b64encode(data: bytes) -> str:
    """Return standard Base64 without line breaks."""
    return base64.b64encode(data).decode("ascii")


def b64decode(value: str, *, expected_length: int | None = None) -> bytes:
    """Decode standard Base64 and optionally enforce the decoded length."""
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise EncodingError("value is not valid standard Base64") from exc
    if expected_length is not None and len(decoded) != expected_length:
        raise EncodingError(
            f"decoded value must be {expected_length} bytes, got {len(decoded)}"
        )
    return decoded
