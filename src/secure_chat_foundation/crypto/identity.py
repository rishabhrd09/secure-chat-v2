"""Device identity and public-key bundle helpers.

The educational E2EE client uses two separate key pairs:

* X25519 for key agreement.
* Ed25519 for signing the session-init message.

The server stores only the public bundle. A bundle's self-signature proves that
its fields are internally consistent; it does *not* stop a malicious directory
from substituting an entirely different bundle. The client therefore pins peer
keys and exposes a safety-number-style fingerprint for human verification.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .encoding import b64decode, b64encode

PROTOCOL_LABEL = b"secure-chat-foundation/v1"


@dataclass(frozen=True)
class PublicBundle:
    device_id: str
    agreement_public_key_b64: str
    signing_public_key_b64: str
    bundle_signature_b64: str

    def as_dict(self) -> dict[str, str]:
        return {
            "device_id": self.device_id,
            "agreement_public_key_b64": self.agreement_public_key_b64,
            "signing_public_key_b64": self.signing_public_key_b64,
            "bundle_signature_b64": self.bundle_signature_b64,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> PublicBundle:
        return cls(
            device_id=str(value["device_id"]),
            agreement_public_key_b64=str(value["agreement_public_key_b64"]),
            signing_public_key_b64=str(value["signing_public_key_b64"]),
            bundle_signature_b64=str(value["bundle_signature_b64"]),
        )

    @property
    def agreement_public_key(self) -> X25519PublicKey:
        return X25519PublicKey.from_public_bytes(
            b64decode(self.agreement_public_key_b64, expected_length=32)
        )

    @property
    def signing_public_key(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(
            b64decode(self.signing_public_key_b64, expected_length=32)
        )

    def verify_self_signature(self) -> None:
        signature = b64decode(self.bundle_signature_b64, expected_length=64)
        try:
            self.signing_public_key.verify(signature, _bundle_payload(self))
        except InvalidSignature as exc:
            raise ValueError("public bundle signature is invalid") from exc


@dataclass
class IdentityKeyPair:
    device_id: str
    agreement_private_key: X25519PrivateKey
    signing_private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls, device_id: str) -> IdentityKeyPair:
        return cls(
            device_id=device_id,
            agreement_private_key=X25519PrivateKey.generate(),
            signing_private_key=Ed25519PrivateKey.generate(),
        )

    @property
    def agreement_public_bytes(self) -> bytes:
        return self.agreement_private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    @property
    def signing_public_bytes(self) -> bytes:
        return self.signing_private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    def public_bundle(self) -> PublicBundle:
        unsigned = PublicBundle(
            device_id=self.device_id,
            agreement_public_key_b64=b64encode(self.agreement_public_bytes),
            signing_public_key_b64=b64encode(self.signing_public_bytes),
            bundle_signature_b64="",
        )
        signature = self.signing_private_key.sign(_bundle_payload(unsigned))
        return PublicBundle(
            device_id=unsigned.device_id,
            agreement_public_key_b64=unsigned.agreement_public_key_b64,
            signing_public_key_b64=unsigned.signing_public_key_b64,
            bundle_signature_b64=b64encode(signature),
        )

    def to_dict(self) -> dict[str, str]:
        agreement_private = self.agreement_private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        signing_private = self.signing_private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        return {
            "device_id": self.device_id,
            "agreement_private_key_b64": b64encode(agreement_private),
            "signing_private_key_b64": b64encode(signing_private),
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> IdentityKeyPair:
        return cls(
            device_id=str(value["device_id"]),
            agreement_private_key=X25519PrivateKey.from_private_bytes(
                b64decode(str(value["agreement_private_key_b64"]), expected_length=32)
            ),
            signing_private_key=Ed25519PrivateKey.from_private_bytes(
                b64decode(str(value["signing_private_key_b64"]), expected_length=32)
            ),
        )


def _bundle_payload(bundle: PublicBundle) -> bytes:
    body = {
        "agreement_public_key_b64": bundle.agreement_public_key_b64,
        "device_id": bundle.device_id,
        "signing_public_key_b64": bundle.signing_public_key_b64,
        "version": 1,
    }
    return PROTOCOL_LABEL + b"|bundle|" + json.dumps(
        body, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def safety_number(first: PublicBundle, second: PublicBundle) -> str:
    """Return a symmetric, human-comparable fingerprint for two identities."""
    first.verify_self_signature()
    second.verify_self_signature()
    entries = sorted(
        [
            first.device_id.encode("utf-8") + b":" + first.signing_public_key_b64.encode(),
            second.device_id.encode("utf-8") + b":" + second.signing_public_key_b64.encode(),
        ]
    )
    digest = hashlib.sha256(PROTOCOL_LABEL + b"|safety-number|" + b"|".join(entries)).digest()
    # Decimal groups are easier to compare over a call than a long hex string.
    number = str(int.from_bytes(digest, "big")).zfill(78)[:60]
    return " ".join(number[index : index + 5] for index in range(0, 60, 5))
