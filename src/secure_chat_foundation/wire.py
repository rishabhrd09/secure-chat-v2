"""What travels between the client and the relay, defined once for both sides."""

from __future__ import annotations

import re

# A header name, not a secret.
INVITE_TOKEN_HEADER = "X-Invite-Token"  # noqa: S105  # nosec B105
# Plain HTTP is acceptable only to these hosts, and they never count as public origins.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
# Device names, 3 to 64 characters. Lower case only, so "Bob-Laptop" cannot pose as
# "bob-laptop". The characters that separate names in the key-derivation labels and the
# safety number ("|", ":" and ">") are not allowed, so those can never be ambiguous.
DEVICE_ID_PATTERN = r"^[a-z0-9][a-z0-9_.-]{2,63}$"


def is_device_id(value: str) -> bool:
    return re.fullmatch(DEVICE_ID_PATTERN, value) is not None
