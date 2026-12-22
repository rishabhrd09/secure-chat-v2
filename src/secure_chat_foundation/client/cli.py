"""Command-line educational client for the secure-chat foundation project."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import json
import os
import shutil
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx

from secure_chat_foundation.crypto.encoding import EncodingError
from secure_chat_foundation.crypto.identity import PublicBundle, safety_number
from secure_chat_foundation.crypto.ratchet import RatchetError, ReplayDetected, SkipLimitExceeded
from secure_chat_foundation.crypto.session import (
    AuthenticationFailed,
    EncryptedEnvelope,
    EnvelopeMismatch,
    SessionError,
    SessionState,
)
from secure_chat_foundation.dispositions import RejectReason
from secure_chat_foundation.wire import is_device_id

from .api_client import (
    DeviceRevoked,
    InviteRequired,
    RelayClient,
    RelayRefused,
    RelayUnavailable,
)
from .listen import listen
from .store import LocalState, QuarantineRecord, StateFile, state_not_found
from .terminal import format_message, printable

DEFAULT_STATE = Path(".secure-chat-client.json")
# The name of an environment variable, not a secret value.
PASSPHRASE_ENV = "SECURE_CHAT_PASSPHRASE"  # noqa: S105  # nosec B105
INVITE_TOKEN_ENV = "SECURE_CHAT_INVITE_TOKEN"  # noqa: S105  # nosec B105
INBOX_PAGE_SIZE = 100
MAX_INBOX_PAGES = 50
# Sessions that one peer may start with this device. Beyond that, new ones are refused.
# Dropping old ones instead would let a malicious relay deliver their first message again.
MAX_SESSIONS_PER_PEER = 50


class PeerKeyChanged(RuntimeError):
    """The directory returned a different key than the one pinned for a peer."""


class PeerRevoked(RuntimeError):
    """The relay reports that a peer device has been revoked."""


class MessageRefused(RuntimeError):
    """The relay refused a message for good; it was dropped, not queued for retry."""


PeerStatus = PublicBundle | Literal["held", "revoked"]


@dataclass
class SyncReport:
    delivered: list[tuple[str, str]] = field(default_factory=list)
    quarantined: list[QuarantineRecord] = field(default_factory=list)
    held: list[tuple[int, str]] = field(default_factory=list)
    # Per sender: messages that were skipped over and have not arrived.
    missing: Counter[str] = field(default_factory=Counter)
    duplicates: int = 0
    more_pending: bool = False


class _Rejected(Exception):
    def __init__(self, reason: RejectReason) -> None:
        super().__init__(reason)
        self.reason: RejectReason = reason


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-chat-client",
        description="Educational E2EE client; not Signal-compatible or audited.",
    )
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create a local device identity")
    init_parser.add_argument("device_id", type=device_name)
    init_parser.set_defaults(run=_run_init)

    register_parser = subparsers.add_parser("register", help="register public keys")
    register_parser.add_argument("--server", required=True)
    register_parser.set_defaults(run=_run_register)

    fingerprint_parser = subparsers.add_parser(
        "fingerprint", help="pin/fetch a peer and print the safety number"
    )
    fingerprint_parser.add_argument("peer_device_id", type=device_name)
    fingerprint_parser.add_argument(
        "--accept-key-change",
        action="store_true",
        help="trust the peer's new keys, after comparing the new safety number",
    )
    fingerprint_parser.set_defaults(run=_run_fingerprint)

    send_parser = subparsers.add_parser("send", help="encrypt and queue one message")
    send_parser.add_argument("peer_device_id", type=device_name)
    send_parser.add_argument(
        "message", nargs="?", help="asked for when left out, which keeps it out of shell history"
    )
    send_parser.add_argument(
        "--new-session",
        action="store_true",
        help="start again with new keys, when the peer cannot open your messages",
    )
    send_parser.set_defaults(run=_run_send)

    subparsers.add_parser(
        "sync", help="download, decrypt, display, and acknowledge messages"
    ).set_defaults(run=_run_sync)
    subparsers.add_parser(
        "listen", help="like sync, then show new messages as they arrive (Ctrl-C stops)"
    ).set_defaults(run=_run_listen)
    subparsers.add_parser(
        "quarantine", help="list rejected messages (no content is kept)"
    ).set_defaults(run=_run_quarantine)
    revoke_parser = subparsers.add_parser(
        "revoke", help="permanently revoke this device (for example before disposal)"
    )
    revoke_parser.add_argument("--reason", choices=("retired", "compromised"), default="retired")
    revoke_parser.add_argument("--yes", action="store_true", help="confirm the revocation")
    revoke_parser.set_defaults(run=_run_revoke)
    subparsers.add_parser("status", help="show non-secret local state summary").set_defaults(
        run=_run_status
    )
    return parser


def device_name(value: str) -> str:
    """An argparse type: a name that the relay accepts and that cannot be mistaken for another."""
    if not is_device_id(value):
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a device name: use 3 to 64 lower-case letters, digits, "
            "dots, dashes or underscores, starting with a letter or digit"
        )
    return value


def main(argv: list[str] | None = None) -> None:
    if isinstance(sys.stdout, io.TextIOWrapper):
        # Show what the terminal's encoding lacks as an escape, instead of failing halfway.
        sys.stdout.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (OSError, EOFError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except KeyboardInterrupt:
        # Safe at any point: every message is saved before it is acknowledged or sent.
        raise SystemExit(130) from None


# One handler per command, wired in build_parser.


def _run_init(args: argparse.Namespace) -> None:
    store = StateFile(args.state, read_passphrase(confirm=True))
    state = store.create(args.device_id)
    print(f"created device {state.identity.device_id!r} in {args.state}")
    print("private keys are encrypted with your passphrase; do not commit this file")


def _state_file(args: argparse.Namespace) -> StateFile:
    """The device's state file. Nobody has to type a passphrase for one that is not there."""
    if not args.state.exists():
        raise state_not_found(args.state)
    return StateFile(args.state, read_passphrase(confirm=False))


@contextmanager
def _open_state(args: argparse.Namespace) -> Iterator[tuple[LocalState, StateFile]]:
    """Unlock the state, and keep other commands away from it until this one is done."""
    store = _state_file(args)
    with store.opened() as state:
        yield state, store


def _run_register(args: argparse.Namespace) -> None:
    with _open_state(args) as (state, store):
        register_interactively(state, store, args.server)


def _run_fingerprint(args: argparse.Namespace) -> None:
    with _open_state(args) as (state, store):
        peer = fetch_and_pin(state, args.peer_device_id, accept_key_change=args.accept_key_change)
        store.save(state)
        print_safety_number(state, peer)


def _run_send(args: argparse.Namespace) -> None:
    store = _state_file(args)
    message = args.message
    if message is None:
        # After the passphrase, as in every command: typed here out of habit, the passphrase
        # would go to the peer. Unlocking first refuses a wrong one before a message is typed,
        # and meanwhile the file is free again for a command in another terminal.
        with store.opened():
            pass
        message = input("Message: ")
    with store.opened() as state:
        send_message(state, store, args.peer_device_id, message, new_session=args.new_session)


def _run_sync(args: argparse.Namespace) -> None:
    with _open_state(args) as (state, store):
        report = sync_messages(state, store)
    if not (report.delivered or report.quarantined or report.held or report.duplicates):
        print("inbox is empty")


def _run_listen(args: argparse.Namespace) -> None:
    store = _state_file(args)

    def sync() -> None:
        # The state is locked only meanwhile, so `send` works in another terminal.
        with store.opened() as state:
            while sync_messages(state, store).more_pending:
                pass

    with store.opened() as state:
        relay = relay_for(state)
    print("showing messages as they arrive; press Ctrl-C to stop")
    with suppress(KeyboardInterrupt):
        listen(relay, sync)


def _run_quarantine(args: argparse.Namespace) -> None:
    with _open_state(args) as (state, _store):
        show_quarantine(state)


def _run_revoke(args: argparse.Namespace) -> None:
    with _open_state(args) as (state, store):
        revoke_device(state, store, reason=args.reason, confirmed=args.yes)


def _run_status(args: argparse.Namespace) -> None:
    with _open_state(args) as (state, _store):
        show_status(state)


def register(
    state: LocalState,
    store: StateFile,
    server_url: str,
    *,
    invite_token: str | None = None,
    http: httpx.Client | None = None,
) -> None:
    if state.bearer_token:
        raise RuntimeError("device is already registered in this local state")
    client = RelayClient(server_url, http=http)
    try:
        token = client.register(state.identity.public_bundle(), invite_token=invite_token)
    except RelayRefused as exc:
        if exc.status_code != 409:
            raise
        raise RuntimeError(
            f"the name {state.identity.device_id!r} is already taken on this relay. If it was "
            "you, in an attempt that was cut off, its token is lost and the name stays "
            "reserved: create a device with another name"
        ) from exc
    state.server_url = server_url.rstrip("/")
    state.bearer_token = token
    store.save(state)
    print(f"registered {state.identity.device_id!r} at {state.server_url}")


def register_interactively(
    state: LocalState,
    store: StateFile,
    server_url: str,
    *,
    http: httpx.Client | None = None,
) -> None:
    """Register with the invite token from the environment, or ask for one if refused."""
    invite_token = os.environ.get(INVITE_TOKEN_ENV) or None
    try:
        register(state, store, server_url, invite_token=invite_token, http=http)
    except InviteRequired:
        if invite_token is not None or not sys.stdin.isatty():
            raise
        prompted = getpass.getpass("Invite token: ")
        register(state, store, server_url, invite_token=prompted, http=http)


def fetch_and_pin(
    state: LocalState,
    peer_device_id: str,
    *,
    accept_key_change: bool = False,
    http: httpx.Client | None = None,
) -> PublicBundle:
    """The peer's keys: trusted and pinned when first seen, and never replaced silently."""
    if peer_device_id in state.revoked_peers:
        raise PeerRevoked(f"peer {peer_device_id} has been revoked; do not send to or trust it")
    client = relay_for(state, http=http)
    try:
        fetched = client.get_bundle(peer_device_id)
    except DeviceRevoked as exc:
        _mark_peer_revoked(state, peer_device_id)
        raise PeerRevoked(
            f"peer {peer_device_id} has been revoked; do not send to or trust it"
        ) from exc
    fetched.verify_self_signature()
    if fetched.device_id != peer_device_id:
        # Valid keys, but someone else's: that device could read what we send.
        raise ValueError(f"the relay sent the keys of another device than {peer_device_id}")
    pinned = state.pinned_peers.get(peer_device_id)
    if pinned is not None and pinned.as_dict() != fetched.as_dict():
        if not accept_key_change:
            raise PeerKeyChanged(
                f"the keys of {peer_device_id} have changed. A relay never replaces the keys of "
                "a registered device, so either it was set up again, or someone is trying to "
                "read your messages. Compare this safety number with the owner, over a call:\n"
                f"  {safety_number(state.identity.public_bundle(), fetched)}\n"
                "Only if it matches, run: secure-chat-client fingerprint "
                f"{peer_device_id} --accept-key-change"
            )
        # A key change invalidates old sessions with that peer.
        for session_id, session in list(state.sessions.items()):
            if session.peer_device_id == peer_device_id:
                state.sessions.pop(session_id, None)
        state.active_session_by_peer.pop(peer_device_id, None)
    state.pinned_peers[peer_device_id] = fetched
    return fetched


def _meet_or_fetch(
    state: LocalState, peer_device_id: str, http: httpx.Client | None
) -> PublicBundle:
    """fetch_and_pin, showing the safety number the first time: only a comparison proves it."""
    first_contact = peer_device_id not in state.pinned_peers
    peer = fetch_and_pin(state, peer_device_id, http=http)
    if first_contact:
        print(f"first contact with {peer_device_id}; its keys are pinned from now on")
        print_safety_number(state, peer)
    return peer


def _mark_peer_revoked(state: LocalState, peer_device_id: str) -> None:
    state.revoked_peers.setdefault(peer_device_id, _now_iso())
    for session_id, session in list(state.sessions.items()):
        if session.peer_device_id == peer_device_id:
            state.sessions.pop(session_id, None)
    state.active_session_by_peer.pop(peer_device_id, None)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def print_safety_number(state: LocalState, peer: PublicBundle) -> None:
    print(f"safety number for {state.identity.device_id} ↔ {peer.device_id}:")
    print(safety_number(state.identity.public_bundle(), peer))
    print("compare this value over a trusted out-of-band channel")


def flush_outbox(
    state: LocalState,
    store: StateFile,
    *,
    http: httpx.Client | None = None,
) -> dict[str, str]:
    """Send what is waiting; return {client_message_id: reason} for what the relay refused.

    A refused envelope is dropped, or it would block every later message. If it
    started a session, the session goes too, so that the next message starts a
    new one the peer can decrypt. RelayUnavailable leaves everything waiting.
    """
    refused: dict[str, str] = {}
    while state.outbox:
        envelope = state.outbox[0]
        client = relay_for(state, http=http)
        try:
            client.send(envelope)
            print(
                f"sent encrypted message {envelope.client_message_id} to "
                f"{envelope.recipient_device_id} "
                f"(session={envelope.session_id}, n={envelope.message_number})"
            )
        except DeviceRevoked:
            # The recipient was revoked; this envelope can never be delivered.
            _mark_peer_revoked(state, envelope.recipient_device_id)
            print(f"dropped a queued message to revoked device {envelope.recipient_device_id}")
        except RelayRefused as exc:
            refused[envelope.client_message_id] = str(exc)
            if envelope.session_init is not None:
                state.sessions.pop(envelope.session_id, None)
            print(f"dropped message {envelope.client_message_id}: {exc}")
        del state.outbox[0]
        store.save(state)
    return refused


def send_message(
    state: LocalState,
    store: StateFile,
    peer_device_id: str,
    message: str,
    *,
    new_session: bool = False,
    http: httpx.Client | None = None,
) -> None:
    if not message:
        raise ValueError("the message is empty")
    flush_outbox(state, store, http=http)
    try:
        peer = _meet_or_fetch(state, peer_device_id, http)
    except PeerRevoked:
        store.save(state)
        raise
    if new_session:
        # The old session stays, for messages that are still on their way in it.
        state.active_session_by_peer.pop(peer_device_id, None)
    session_id = state.active_session_by_peer.get(peer_device_id)
    session = state.sessions.get(session_id) if session_id else None
    if session is None:
        session = SessionState.initiate(state.identity, peer)
        state.sessions[session.session_id] = session
        state.active_session_by_peer[peer_device_id] = session.session_id
        print(f"created authenticated session {session.session_id}")
    envelope = session.encrypt(message.encode("utf-8"))
    # Persist the advanced ratchet state and exact envelope before network I/O.
    # A retry sends the same idempotent envelope instead of reusing/losing a key.
    state.outbox.append(envelope)
    store.save(state)
    try:
        refused = flush_outbox(state, store, http=http)
    except RelayUnavailable as exc:
        raise RelayUnavailable(
            f"{exc}\nyour message is saved, and goes out with the next send or sync"
        ) from exc
    if envelope.client_message_id in refused:
        raise MessageRefused(f"message not sent: {refused[envelope.client_message_id]}")


def sync_messages(
    state: LocalState,
    store: StateFile,
    *,
    http: httpx.Client | None = None,
) -> SyncReport:
    """Fetch every inbox page and process each message in isolation.

    One bad envelope can no longer stop the inbox: it is quarantined (content
    discarded) and acknowledged as rejected so the queue advances.  Messages from a
    peer whose key changed are held unacknowledged until the user verifies it.
    Messages of our own that are still waiting go out first.
    """
    client = relay_for(state, http=http)
    try:
        flush_outbox(state, store, http=http)
    except RelayUnavailable as exc:
        print(f"{len(state.outbox)} message(s) of yours are still waiting: {exc}")
    report = SyncReport()
    already_missing = _missing_messages(state)
    peers: dict[str, PeerStatus] = {}
    cursor = 0
    for _page in range(MAX_INBOX_PAGES):
        page = client.inbox(cursor=cursor, limit=INBOX_PAGE_SIZE)
        raw_messages = list(page.get("messages", []))
        if not raw_messages:
            break
        for raw in raw_messages:
            _process_inbox_message(state, store, client, dict(raw), peers, report, http)
        cursor = int(page.get("next_cursor", cursor))
    else:
        report.more_pending = True
    for sender, _session_id, _number in _missing_messages(state) - already_missing:
        report.missing[sender] += 1
    store.save(state)
    _print_sync_summary(report, state.identity.device_id)
    return report


def _missing_messages(state: LocalState) -> set[tuple[str, str, int]]:
    """Every (sender, session, number) that a later message has overtaken."""
    return {
        (session.peer_device_id, session_id, number)
        for session_id, session in state.sessions.items()
        for number in session.receiving_chain.skipped_message_keys
    }


def _process_inbox_message(
    state: LocalState,
    store: StateFile,
    client: RelayClient,
    raw: dict[str, Any],
    peers: dict[str, PeerStatus],
    report: SyncReport,
    http: httpx.Client | None,
) -> None:
    server_message_id = int(raw["message_id"])
    try:
        envelope = EncryptedEnvelope.from_dict(raw)
        if not is_device_id(envelope.sender_device_id):
            raise ValueError("not a device name")
    except (KeyError, TypeError, ValueError):
        _quarantine(state, store, client, raw, server_message_id, "malformed", report)
        return

    message_key = f"{envelope.sender_device_id}|{envelope.client_message_id}"
    if state.is_processed(message_key):
        # Already delivered: a retry after a lost ack, or a replay.  Never show it twice.
        client.ack(server_message_id)
        report.duplicates += 1
        return

    sender = envelope.sender_device_id
    peer = _peer_status(state, sender, peers, http)
    if isinstance(peer, str):
        if peer == "held":
            report.held.append((server_message_id, sender))
        else:
            # Revocation may mean the device was compromised: do not show its messages.
            _quarantine(state, store, client, raw, server_message_id, "sender_revoked", report)
        return

    try:
        session, plaintext, is_new_session = _open(state, peer, envelope)
    except _Rejected as rejected:
        _quarantine(state, store, client, raw, server_message_id, rejected.reason, report)
        return
    if is_new_session:
        # Commit-after-verify also covers session creation (see ADR-005, ADR-007).
        state.sessions[session.session_id] = session
        state.active_session_by_peer[peer.device_id] = session.session_id
    # Show the message, then save, then acknowledge: if anything stops in between, the
    # message is still there and comes again. The other way round it would be lost.
    text = plaintext.decode("utf-8", errors="replace")
    width = shutil.get_terminal_size().columns if sys.stdout.isatty() else None
    print(format_message(sender, text, width=width), flush=True)
    report.delivered.append((sender, text))
    state.remember_processed(message_key)
    store.save(state)
    client.ack(server_message_id)


def _peer_status(
    state: LocalState, sender: str, peers: dict[str, PeerStatus], http: httpx.Client | None
) -> PeerStatus:
    """The sender's pinned bundle, or why its messages are not shown; looked up once per sync."""
    if sender not in peers:
        try:
            peers[sender] = _meet_or_fetch(state, sender, http)
        except PeerKeyChanged:
            peers[sender] = "held"
        except PeerRevoked:
            peers[sender] = "revoked"
    return peers[sender]


def _open(
    state: LocalState, peer: PublicBundle, envelope: EncryptedEnvelope
) -> tuple[SessionState, bytes, bool]:
    """Decrypt an envelope, accepting the session it starts if it carries a session_init.

    Returns the session, the plaintext and whether the session is new. Nothing is
    stored here: the caller keeps a new session only once its message verified.
    Raises _Rejected with the content-free reason to report.
    """
    session = state.sessions.get(envelope.session_id)
    is_new_session = session is None
    try:
        if session is None:
            if envelope.session_init is None:
                raise _Rejected("unknown_session")
            if _sessions_started_by(state, peer.device_id) >= MAX_SESSIONS_PER_PEER:
                raise _Rejected("invalid_session_init")
            try:
                session = SessionState.accept(state.identity, peer, envelope.session_init)
            except SessionError as exc:
                raise _Rejected("invalid_session_init") from exc
        return session, session.decrypt(envelope), is_new_session
    except (RatchetError, SessionError, EncodingError, ValueError) as exc:
        raise _Rejected(_failure_reason(exc)) from exc


def _sessions_started_by(state: LocalState, peer_device_id: str) -> int:
    return sum(
        session.role == "responder" and session.peer_device_id == peer_device_id
        for session in state.sessions.values()
    )


# How each way a message can fail to open is reported, most specific first; any
# other failure is "malformed".
_FAILURE_REASONS: tuple[tuple[type[Exception], RejectReason], ...] = (
    (AuthenticationFailed, "authentication_failed"),
    (EnvelopeMismatch, "envelope_mismatch"),
    (ReplayDetected, "replay"),
    (SkipLimitExceeded, "skip_limit"),
)


def _failure_reason(failure: Exception) -> RejectReason:
    return next(
        (reason for kind, reason in _FAILURE_REASONS if isinstance(failure, kind)), "malformed"
    )


def _quarantine(
    state: LocalState,
    store: StateFile,
    client: RelayClient,
    raw: dict[str, Any],
    server_message_id: int,
    reason: RejectReason,
    report: SyncReport,
) -> None:
    number = raw.get("message_number")
    record = QuarantineRecord(
        server_message_id=server_message_id,
        sender_device_id=_text_or_none(raw.get("sender_device_id")),
        session_id=_text_or_none(raw.get("session_id")),
        message_number=number if isinstance(number, int) else None,
        reason=reason,
        envelope_sha256=_raw_envelope_digest(raw),
        quarantined_at=_now_iso(),
    )
    state.add_quarantine(record)
    store.save(state)
    report.quarantined.append(record)
    client.ack(server_message_id, disposition="rejected", reason=reason)


def _raw_envelope_digest(raw: dict[str, Any]) -> str:
    content = {key: value for key, value in raw.items() if key not in {"message_id", "created_at"}}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _text_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _print_sync_summary(report: SyncReport, own_device_id: str) -> None:
    for sender, count in sorted(report.missing.items()):
        print(
            f"{count} earlier message(s) from {sender} did not arrive: refused when sent, "
            "expired, delayed, or held back by the relay"
        )
    if report.quarantined:
        reasons = Counter(record.reason for record in report.quarantined)
        summary = ", ".join(f"{reason}={count}" for reason, count in sorted(reasons.items()))
        print(
            f"quarantined {len(report.quarantined)} message(s) [{summary}]; "
            "their content was discarded (see: secure-chat-client quarantine)"
        )
    # Both reasons mean that messages this device needed first never came.
    for sender in sorted(
        {
            record.sender_device_id
            for record in report.quarantined
            if record.sender_device_id and record.reason in ("unknown_session", "skip_limit")
        }
    ):
        print(
            f"to hear from {sender} again, ask them to start over: "
            f"secure-chat-client send {own_device_id} --new-session"
        )
    for sender in sorted({sender for _message_id, sender in report.held}):
        count = sum(1 for _message_id, held_sender in report.held if held_sender == sender)
        print(
            f"held {count} message(s) from {sender}: its keys have changed. To see what that "
            f"means and what to compare: secure-chat-client fingerprint {sender}"
        )
    if report.more_pending:
        print("more messages are waiting; run sync again")


def revoke_device(
    state: LocalState,
    store: StateFile,
    *,
    reason: str,
    confirmed: bool,
    http: httpx.Client | None = None,
) -> None:
    """Revoke this device at the relay.  Permanent: the device ID cannot be reused."""
    if not confirmed:
        raise RuntimeError(
            "revocation is permanent: this device's token stops working and its ID can "
            "never be registered again. Rerun with --yes to confirm"
        )
    client = relay_for(state, http=http)
    result = client.revoke_self(reason)
    state.revoked_at = _now_iso()
    state.bearer_token = None
    state.outbox.clear()
    store.save(state)
    print(
        f"revoked {state.identity.device_id}; the relay purged "
        f"{result.get('purged_messages', 0)} queued message(s)"
    )


def show_quarantine(state: LocalState) -> None:
    if not state.quarantine:
        print("no quarantined messages")
        return
    for record in state.quarantine:
        print(
            f"{record.quarantined_at}  id={record.server_message_id}  "
            f"from={printable(record.sender_device_id or '?')}  reason={record.reason}  "
            f"sha256={record.envelope_sha256[:16]}…"
        )


def show_status(state: LocalState) -> None:
    print(f"device: {state.identity.device_id}")
    print(f"server: {state.server_url or '<not registered>'}")
    print(f"pinned peers: {', '.join(sorted(state.pinned_peers)) or '<none>'}")
    print(f"sessions: {len(state.sessions)}")
    print(f"pending outbox envelopes: {len(state.outbox)}")
    print(f"delivered-message keys retained: {len(state.processed_message_keys)}")
    print(f"quarantined messages: {len(state.quarantine)}")
    if state.revoked_peers:
        print(f"revoked peers: {', '.join(sorted(state.revoked_peers))}")
    if state.revoked_at:
        print(f"this device was revoked at {state.revoked_at}")


def read_passphrase(*, confirm: bool) -> str:
    """Passphrase from SECURE_CHAT_PASSPHRASE (scripts, demos) or an interactive prompt."""
    from_env = os.environ.get(PASSPHRASE_ENV)
    if from_env:
        return from_env
    if not sys.stdin.isatty():
        raise RuntimeError(f"no passphrase available: set {PASSPHRASE_ENV} or run interactively")
    passphrase = getpass.getpass("State passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != passphrase:
        raise ValueError("passphrases do not match")
    return passphrase


def relay_for(state: LocalState, *, http: httpx.Client | None = None) -> RelayClient:
    if state.revoked_at:
        raise RuntimeError(
            f"this device was revoked at {state.revoked_at}; create a new device with init"
        )
    if not state.server_url or not state.bearer_token:
        raise RuntimeError("device is not registered; run register first")
    return RelayClient(state.server_url, state.bearer_token, http=http)


if __name__ == "__main__":
    main()
