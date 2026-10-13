"""A compact symmetric ratchet with bounded out-of-order delivery.

This is intentionally *not* a full Signal Double Ratchet. It demonstrates the
real per-message KDF-chain idea, replay detection, skipped-key bounds, and
state-commit-after-authentication rule. A production messenger should use a
reviewed protocol implementation rather than this teaching component.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .encoding import b64decode, b64encode
from .kdf import derive_message_and_next_chain_key

DEFAULT_MAX_SKIP = 50


class RatchetError(Exception):
    """Base class for ratchet-state errors."""


class ReplayDetected(RatchetError):
    """Raised when a consumed or too-old message number is received again."""


class SkipLimitExceeded(RatchetError):
    """Raised when an attacker asks the client to derive too many skipped keys."""


@dataclass
class SendingChain:
    chain_key: bytes
    next_message_number: int = 0

    def next_key(self) -> tuple[int, bytes]:
        message_key, next_chain_key = derive_message_and_next_chain_key(self.chain_key)
        message_number = self.next_message_number
        self.chain_key = next_chain_key
        self.next_message_number += 1
        return message_number, message_key

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_key_b64": b64encode(self.chain_key),
            "next_message_number": self.next_message_number,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> SendingChain:
        return cls(
            chain_key=b64decode(str(value["chain_key_b64"]), expected_length=32),
            next_message_number=int(value["next_message_number"]),
        )


@dataclass
class ReceivingChain:
    chain_key: bytes
    next_message_number: int = 0
    skipped_message_keys: dict[int, bytes] = field(default_factory=dict)
    max_skip: int = DEFAULT_MAX_SKIP

    def preview_key(self, message_number: int) -> tuple[bytes, ReceivingChain]:
        """Return a key and candidate state without mutating the live state.

        The caller must commit the candidate only after AEAD authentication
        succeeds. Otherwise, a forged packet could advance and desynchronize
        the receiver's ratchet state.
        """
        if message_number < 0:
            raise RatchetError("message number cannot be negative")

        candidate = ReceivingChain(
            chain_key=self.chain_key,
            next_message_number=self.next_message_number,
            skipped_message_keys=dict(self.skipped_message_keys),
            max_skip=self.max_skip,
        )

        if message_number < candidate.next_message_number:
            try:
                return candidate.skipped_message_keys.pop(message_number), candidate
            except KeyError as exc:
                raise ReplayDetected(
                    f"message {message_number} was already consumed or is too old"
                ) from exc

        gap = message_number - candidate.next_message_number
        if gap > candidate.max_skip:
            raise SkipLimitExceeded(
                f"message gap {gap} exceeds MAX_SKIP={candidate.max_skip}"
            )

        while candidate.next_message_number < message_number:
            skipped_number, skipped_key = candidate._next_key()
            candidate.skipped_message_keys[skipped_number] = skipped_key

        _, target_key = candidate._next_key()
        return target_key, candidate

    def _next_key(self) -> tuple[int, bytes]:
        message_key, next_chain_key = derive_message_and_next_chain_key(self.chain_key)
        message_number = self.next_message_number
        self.chain_key = next_chain_key
        self.next_message_number += 1
        return message_number, message_key

    def commit(self, candidate: ReceivingChain) -> None:
        self.chain_key = candidate.chain_key
        self.next_message_number = candidate.next_message_number
        self.skipped_message_keys = dict(candidate.skipped_message_keys)
        self.max_skip = candidate.max_skip

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_key_b64": b64encode(self.chain_key),
            "next_message_number": self.next_message_number,
            "max_skip": self.max_skip,
            "skipped_message_keys": {
                str(number): b64encode(key)
                for number, key in sorted(self.skipped_message_keys.items())
            },
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> ReceivingChain:
        return cls(
            chain_key=b64decode(str(value["chain_key_b64"]), expected_length=32),
            next_message_number=int(value["next_message_number"]),
            max_skip=int(value.get("max_skip", DEFAULT_MAX_SKIP)),
            skipped_message_keys={
                int(number): b64decode(str(key), expected_length=32)
                for number, key in dict(value.get("skipped_message_keys", {})).items()
            },
        )
