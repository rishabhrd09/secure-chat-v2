"""Local client state with atomic writes and restrictive file permissions.

This file stores private identity and ratchet state, so it must never be
committed.  chmod(0600) is only a development safeguard; production clients
should use an OS keychain / hardware-backed keystore and an encrypted database.
"""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from secure_chat_foundation.crypto.identity import IdentityKeyPair, PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionState


@dataclass
class LocalState:
    identity: IdentityKeyPair
    server_url: str | None = None
    bearer_token: str | None = None
    pinned_peers: dict[str, PublicBundle] = field(default_factory=dict)
    sessions: dict[str, SessionState] = field(default_factory=dict)
    active_session_by_peer: dict[str, str] = field(default_factory=dict)
    outbox: list[EncryptedEnvelope] = field(default_factory=list)
    processed_server_message_ids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "identity": self.identity.to_dict(),
            "server_url": self.server_url,
            "bearer_token": self.bearer_token,
            "pinned_peers": {
                device_id: bundle.as_dict()
                for device_id, bundle in sorted(self.pinned_peers.items())
            },
            "sessions": {
                session_id: session.to_dict()
                for session_id, session in sorted(self.sessions.items())
            },
            "active_session_by_peer": dict(sorted(self.active_session_by_peer.items())),
            "outbox": [envelope.as_dict() for envelope in self.outbox],
            "processed_server_message_ids": self.processed_server_message_ids[-1000:],
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> LocalState:
        return cls(
            identity=IdentityKeyPair.from_dict(dict(value["identity"])),
            server_url=(str(value["server_url"]) if value.get("server_url") else None),
            bearer_token=(
                str(value["bearer_token"]) if value.get("bearer_token") else None
            ),
            pinned_peers={
                device_id: PublicBundle.from_dict(dict(bundle))
                for device_id, bundle in dict(value.get("pinned_peers", {})).items()
            },
            sessions={
                session_id: SessionState.from_dict(dict(session))
                for session_id, session in dict(value.get("sessions", {})).items()
            },
            active_session_by_peer={
                str(peer): str(session_id)
                for peer, session_id in dict(
                    value.get("active_session_by_peer", {})
                ).items()
            },
            outbox=[
                EncryptedEnvelope.from_dict(dict(envelope))
                for envelope in list(value.get("outbox", []))
            ],
            processed_server_message_ids=[
                int(message_id)
                for message_id in list(value.get("processed_server_message_ids", []))
            ],
        )

    def remember_processed(self, server_message_id: int) -> None:
        if server_message_id not in self.processed_server_message_ids:
            self.processed_server_message_ids.append(server_message_id)
        self.processed_server_message_ids = self.processed_server_message_ids[-1000:]


def create_state(path: Path, device_id: str) -> LocalState:
    if path.exists():
        raise FileExistsError(f"state file already exists: {path}")
    state = LocalState(identity=IdentityKeyPair.generate(device_id))
    save_state(path, state)
    return state


def load_state(path: Path) -> LocalState:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"state file not found: {path}; run the init command first"
        ) from exc
    if not isinstance(value, dict):
        raise ValueError("client state must be a JSON object")
    return LocalState.from_dict(value)


def save_state(path: Path, state: LocalState) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(state.to_dict(), indent=2, sort_keys=True) + "\n"
    fd, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        text=True,
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        with suppress(OSError):
            path.chmod(0o600)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
