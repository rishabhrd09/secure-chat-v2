"""What travels between the client and the relay, defined once for both sides."""

from __future__ import annotations

# A header name, not a secret.
INVITE_TOKEN_HEADER = "X-Invite-Token"  # noqa: S105  # nosec B105
# Plain HTTP is acceptable only to these hosts, and they never count as public origins.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
