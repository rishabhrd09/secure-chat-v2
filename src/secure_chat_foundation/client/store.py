"""Local client state, encrypted at rest.

The state holds the device's private identity keys, bearer token and ratchet
state.  It is serialised to JSON and sealed with AES-256-GCM under a key derived
from the user's passphrase with Argon2id.  The plaintext header (format, device
ID, cipher, KDF parameters, salt) is authenticated as associated data, so
editing any of it, including a KDF downgrade, makes decryption fail.

Remaining limits: a passphrase-encrypted file is only as strong as the
passphrase, Python cannot reliably wipe keys from memory, and production
clients should keep keys in an OS keystore or hardware-backed key store.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secure_chat_foundation.crypto.encoding import EncodingError, b64decode, b64encode
from secure_chat_foundation.crypto.identity import IdentityKeyPair, PublicBundle
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionState

if sys.platform == "win32":
    import msvcrt

    def _try_lock(descriptor: int) -> None:
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
else:
    import fcntl

    def _try_lock(descriptor: int) -> None:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


MAX_PROCESSED_KEYS = 2000
MAX_QUARANTINE_RECORDS = 500
# How long a command waits for another one to finish with the state file.
LOCK_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class QuarantineRecord:
    """A rejected inbox message.  Deliberately holds no ciphertext or plaintext."""

    server_message_id: int
    sender_device_id: str | None
    session_id: str | None
    message_number: int | None
    reason: str
    envelope_sha256: str
    quarantined_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_message_id": self.server_message_id,
            "sender_device_id": self.sender_device_id,
            "session_id": self.session_id,
            "message_number": self.message_number,
            "reason": self.reason,
            "envelope_sha256": self.envelope_sha256,
            "quarantined_at": self.quarantined_at,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> QuarantineRecord:
        number = value.get("message_number")
        return cls(
            server_message_id=int(value["server_message_id"]),
            sender_device_id=_optional_str(value.get("sender_device_id")),
            session_id=_optional_str(value.get("session_id")),
            message_number=None if number is None else int(number),
            reason=str(value["reason"]),
            envelope_sha256=str(value["envelope_sha256"]),
            quarantined_at=str(value["quarantined_at"]),
        )


def _optional_str(value: Any) -> str | None:
    return None if value is None else str(value)


@dataclass
class LocalState:
    identity: IdentityKeyPair
    server_url: str | None = None
    bearer_token: str | None = field(default=None, repr=False)
    pinned_peers: dict[str, PublicBundle] = field(default_factory=dict)
    sessions: dict[str, SessionState] = field(default_factory=dict)
    active_session_by_peer: dict[str, str] = field(default_factory=dict)
    outbox: list[EncryptedEnvelope] = field(default_factory=list)
    # "sender|client_message_id" of delivered messages.  The client_message_id is
    # bound into the AEAD associated data; relay-assigned IDs are not trusted.
    processed_message_keys: list[str] = field(default_factory=list)
    quarantine: list[QuarantineRecord] = field(default_factory=list)
    # Set once this device has revoked itself; the state is then read-only history.
    revoked_at: str | None = None
    # Peers the relay reported as revoked: peer device ID -> when we learned it.
    revoked_peers: dict[str, str] = field(default_factory=dict)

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
            "processed_message_keys": self.processed_message_keys[-MAX_PROCESSED_KEYS:],
            "quarantine": [
                record.to_dict() for record in self.quarantine[-MAX_QUARANTINE_RECORDS:]
            ],
            "revoked_at": self.revoked_at,
            "revoked_peers": dict(sorted(self.revoked_peers.items())),
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> LocalState:
        return cls(
            identity=IdentityKeyPair.from_dict(dict(value["identity"])),
            server_url=(str(value["server_url"]) if value.get("server_url") else None),
            bearer_token=(str(value["bearer_token"]) if value.get("bearer_token") else None),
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
                for peer, session_id in dict(value.get("active_session_by_peer", {})).items()
            },
            outbox=[
                EncryptedEnvelope.from_dict(dict(envelope))
                for envelope in list(value.get("outbox", []))
            ],
            processed_message_keys=[
                str(key) for key in list(value.get("processed_message_keys", []))
            ],
            quarantine=[
                QuarantineRecord.from_dict(dict(record))
                for record in list(value.get("quarantine", []))
            ],
            revoked_at=_optional_str(value.get("revoked_at")),
            revoked_peers={
                str(peer): str(seen) for peer, seen in dict(value.get("revoked_peers", {})).items()
            },
        )

    def is_processed(self, message_key: str) -> bool:
        return message_key in self.processed_message_keys

    def remember_processed(self, message_key: str) -> None:
        self.processed_message_keys.append(message_key)
        del self.processed_message_keys[:-MAX_PROCESSED_KEYS]

    def add_quarantine(self, record: QuarantineRecord) -> None:
        if any(existing.envelope_sha256 == record.envelope_sha256 for existing in self.quarantine):
            return
        self.quarantine.append(record)
        self.quarantine = self.quarantine[-MAX_QUARANTINE_RECORDS:]


STATE_FORMAT = "secure-chat-state"
STATE_VERSION = 2
STATE_CIPHER = "AES-256-GCM"
MIN_PASSPHRASE_LENGTH = 12
SALT_BYTES = 16


class StateLocked(ValueError):
    """Wrong passphrase, or the state file was modified."""


class StateFormatError(ValueError):
    """The state file is not a valid encrypted state file."""


class StateBusy(RuntimeError):
    """Another command is using the state file."""


# Bounds checked before any derivation, so a planted file cannot demand
# gigabytes of memory or downgrade below a sane floor.
_KDF_BOUNDS: dict[str, tuple[int, int]] = {
    "time_cost": (1, 10),
    "memory_cost_kib": (8 * 1024, 1024 * 1024),
    "parallelism": (1, 16),
}


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters, stored in (and authenticated with) the file header."""

    time_cost: int
    memory_cost_kib: int
    parallelism: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": "argon2id",
            "time_cost": self.time_cost,
            "memory_cost_kib": self.memory_cost_kib,
            "parallelism": self.parallelism,
        }

    @classmethod
    def from_dict(cls, value: Any) -> KdfParams:
        if not isinstance(value, dict) or value.get("name") != "argon2id":
            raise StateFormatError("unsupported key-derivation function")
        numbers: dict[str, int] = {}
        for name, (low, high) in _KDF_BOUNDS.items():
            number = value.get(name)
            if not isinstance(number, int) or isinstance(number, bool) or not low <= number <= high:
                raise StateFormatError(f"kdf {name} must be an integer in [{low}, {high}]")
            numbers[name] = number
        return cls(**numbers)


# RFC 9106 section 4, second recommended option ("low memory"): t=3, 64 MiB, p=4.
DEFAULT_KDF = KdfParams(time_cost=3, memory_cost_kib=64 * 1024, parallelism=4)


def check_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(
            f"passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters; "
            "a few random words work well"
        )


def derive_state_key(passphrase: str, salt: bytes, kdf: KdfParams) -> bytes:
    # The same accented letter can arrive as one code point or as two, depending on the
    # keyboard; NIST SP 800-63B asks for this normalisation, so both open the file.
    normalised = unicodedata.normalize("NFKC", passphrase)
    return hash_secret_raw(
        secret=normalised.encode("utf-8"),
        salt=salt,
        time_cost=kdf.time_cost,
        memory_cost=kdf.memory_cost_kib,
        parallelism=kdf.parallelism,
        hash_len=32,
        type=Type.ID,
    )


class StateFile:
    """An encrypted state file.  The derived key is cached for the process."""

    def __init__(self, path: Path, passphrase: str, *, kdf: KdfParams = DEFAULT_KDF) -> None:
        self.path = Path(path)
        self._passphrase = passphrase
        self._kdf = kdf
        self._salt: bytes | None = None
        self._key: bytes | None = None

    def create(self, device_id: str) -> LocalState:
        check_passphrase(self._passphrase)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._exclusive():
            if self.path.exists():
                raise FileExistsError(f"state file already exists: {self.path}")
            state = LocalState(identity=IdentityKeyPair.generate(device_id))
            self._salt = os.urandom(SALT_BYTES)
            self._key = derive_state_key(self._passphrase, self._salt, self._kdf)
            self.save(state)
        return state

    @contextmanager
    def opened(self) -> Iterator[LocalState]:
        """The state, with every other command kept out until the end of the block.

        A command rewrites the whole file, so two at once would undo each other's changes:
        a session accepted by one could vanish when the other saves.
        """
        if not self.path.exists():
            raise state_not_found(self.path)
        with self._exclusive():
            yield self.load()

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        # A file of its own, because saving replaces the state file. The operating system
        # drops the lock when the process ends, whatever ended it.
        name = self.path.with_name(self.path.name + ".lock")
        with open(os.open(name, os.O_RDWR | os.O_CREAT, 0o600), "rb") as lock:
            deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    _try_lock(lock.fileno())
                    break
                except (BlockingIOError, PermissionError) as exc:  # Windows raises the second
                    if time.monotonic() >= deadline:
                        raise StateBusy(
                            f"another command is using {self.path}; try again when it is done"
                        ) from exc
                    time.sleep(0.05)
            yield

    def load(self) -> LocalState:
        document = _read_document(self.path)
        header = _validated_header(document)
        kdf = KdfParams.from_dict(header["kdf"])
        salt = _decode(header["salt_b64"], "salt_b64", SALT_BYTES)
        key = derive_state_key(self._passphrase, salt, kdf)
        nonce = _decode(document.get("nonce_b64"), "nonce_b64", 12)
        ciphertext = _decode(document.get("ciphertext_b64"), "ciphertext_b64", None)
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, _aad(header))
        except InvalidTag as exc:
            raise StateLocked(
                "cannot unlock the state file: wrong passphrase, or the file was modified"
            ) from exc
        state = LocalState.from_dict(json.loads(plaintext))
        if state.identity.device_id != header["device_id"]:
            raise StateFormatError("state file header does not match its contents")
        self._kdf, self._salt, self._key = kdf, salt, key
        return state

    def save(self, state: LocalState) -> None:
        if self._key is None or self._salt is None:
            raise RuntimeError("create() or load() the state before saving it")
        header = {
            "format": STATE_FORMAT,
            "version": STATE_VERSION,
            "device_id": state.identity.device_id,
            "cipher": STATE_CIPHER,
            "kdf": self._kdf.to_dict(),
            "salt_b64": b64encode(self._salt),
        }
        nonce = os.urandom(12)
        plaintext = json.dumps(state.to_dict(), sort_keys=True).encode("utf-8")
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, _aad(header))
        document = {
            **header,
            "nonce_b64": b64encode(nonce),
            "ciphertext_b64": b64encode(ciphertext),
        }
        _atomic_write(self.path, json.dumps(document, indent=2, sort_keys=True) + "\n")


def state_not_found(path: Path) -> FileNotFoundError:
    return FileNotFoundError(
        f"state file not found: {path}; run the init command first, or change to the folder "
        "where you ran it"
    )


def _read_document(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise state_not_found(path) from exc
    except json.JSONDecodeError as exc:
        raise StateFormatError(f"{path} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise StateFormatError("client state must be a JSON object")
    return value


def _validated_header(document: dict[str, Any]) -> dict[str, Any]:
    if document.get("format") != STATE_FORMAT:
        raise StateFormatError("not a secure-chat state file")
    if document.get("version") != STATE_VERSION:
        raise StateFormatError(f"unsupported state file version: {document.get('version')!r}")
    if document.get("cipher") != STATE_CIPHER:
        raise StateFormatError("unsupported state cipher")
    if not isinstance(document.get("device_id"), str):
        raise StateFormatError("state file header lacks a device_id")
    return {
        "format": document["format"],
        "version": document["version"],
        "device_id": document["device_id"],
        "cipher": document["cipher"],
        "kdf": document.get("kdf"),
        "salt_b64": document.get("salt_b64"),
    }


def _decode(value: Any, field_name: str, expected_length: int | None) -> bytes:
    if not isinstance(value, str):
        raise StateFormatError(f"state file field {field_name} is missing")
    try:
        return b64decode(value, expected_length=expected_length)
    except EncodingError as exc:
        raise StateFormatError(f"state file field {field_name} is invalid") from exc


def _aad(header: dict[str, Any]) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _atomic_write(path: Path, text: str) -> None:
    # mkstemp creates the file readable and writable by its owner only (0600), and it
    # keeps that mode when it takes the place of the old one.
    fd, temporary_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", text=True)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
