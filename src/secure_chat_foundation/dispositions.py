"""Message dispositions shared by the relay and the client.

When a recipient acknowledges a message it reports whether it was delivered or
rejected.  Rejection reasons are coarse, content-free classifications: they
help an operator spot abuse (for example one sender producing many
authentication failures) without the relay ever seeing plaintext.
"""

from __future__ import annotations

from typing import Literal, get_args

Disposition = Literal["delivered", "rejected"]

RejectReason = Literal[
    "malformed",
    "unknown_session",
    "invalid_session_init",
    "authentication_failed",
    "envelope_mismatch",
    "replay",
    "skip_limit",
    "sender_revoked",
]

REJECT_REASONS: tuple[str, ...] = get_args(RejectReason)
