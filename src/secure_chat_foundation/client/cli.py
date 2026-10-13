"""Command-line educational client for the secure-chat foundation project."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx

from secure_chat_foundation.crypto.identity import PublicBundle, safety_number
from secure_chat_foundation.crypto.session import EncryptedEnvelope, SessionState

from .api_client import RelayClient
from .store import LocalState, create_state, load_state, save_state

DEFAULT_STATE = Path(".secure-chat-client.json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-chat-client",
        description="Educational E2EE client; not Signal-compatible or audited.",
    )
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create a local device identity")
    init_parser.add_argument("device_id")

    register_parser = subparsers.add_parser("register", help="register public keys")
    register_parser.add_argument("--server", required=True)

    fingerprint_parser = subparsers.add_parser(
        "fingerprint", help="pin/fetch a peer and print the safety number"
    )
    fingerprint_parser.add_argument("peer_device_id")
    fingerprint_parser.add_argument("--accept-key-change", action="store_true")

    send_parser = subparsers.add_parser("send", help="encrypt and queue one message")
    send_parser.add_argument("peer_device_id")
    send_parser.add_argument("message")
    send_parser.add_argument("--accept-key-change", action="store_true")

    subparsers.add_parser("sync", help="download, decrypt, display, and acknowledge messages")
    subparsers.add_parser("status", help="show non-secret local state summary")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            state = create_state(args.state, args.device_id)
            print(f"created device {state.identity.device_id!r} in {args.state}")
            print("private keys are stored locally; do not commit this file")
            return

        state = load_state(args.state)
        if args.command == "register":
            register(state, args.state, args.server)
        elif args.command == "fingerprint":
            peer = fetch_and_pin(
                state,
                args.peer_device_id,
                accept_key_change=args.accept_key_change,
            )
            save_state(args.state, state)
            print_safety_number(state, peer)
        elif args.command == "send":
            send_message(
                state,
                args.state,
                args.peer_device_id,
                args.message,
                accept_key_change=args.accept_key_change,
            )
        elif args.command == "sync":
            sync_messages(state, args.state)
        elif args.command == "status":
            show_status(state)
    except (FileNotFoundError, FileExistsError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


def register(
    state: LocalState,
    path: Path,
    server_url: str,
    *,
    http: httpx.Client | None = None,
) -> None:
    if state.bearer_token:
        raise RuntimeError("device is already registered in this local state")
    client = RelayClient(server_url, http=http)
    token = client.register(state.identity.public_bundle())
    state.server_url = server_url.rstrip("/")
    state.bearer_token = token
    save_state(path, state)
    print(f"registered {state.identity.device_id!r} at {state.server_url}")


def fetch_and_pin(
    state: LocalState,
    peer_device_id: str,
    *,
    accept_key_change: bool = False,
    http: httpx.Client | None = None,
) -> PublicBundle:
    client = relay_for(state, http=http)
    fetched = client.get_bundle(peer_device_id)
    fetched.verify_self_signature()
    pinned = state.pinned_peers.get(peer_device_id)
    if pinned is not None and pinned.as_dict() != fetched.as_dict():
        if not accept_key_change:
            raise RuntimeError(
                "peer identity changed; verify out of band, then rerun with "
                "--accept-key-change if the change is legitimate"
            )
        # A key change invalidates old sessions with that peer.
        for session_id, session in list(state.sessions.items()):
            if session.peer_device_id == peer_device_id:
                state.sessions.pop(session_id, None)
        state.active_session_by_peer.pop(peer_device_id, None)
    state.pinned_peers[peer_device_id] = fetched
    return fetched


def print_safety_number(state: LocalState, peer: PublicBundle) -> None:
    print(f"safety number for {state.identity.device_id} ↔ {peer.device_id}:")
    print(safety_number(state.identity.public_bundle(), peer))
    print("compare this value over a trusted out-of-band channel")


def flush_outbox(
    state: LocalState,
    path: Path,
    *,
    http: httpx.Client | None = None,
) -> None:
    if not state.outbox:
        return
    client = relay_for(state, http=http)
    for envelope in list(state.outbox):
        client.send(envelope)
        state.outbox.remove(envelope)
        save_state(path, state)


def send_message(
    state: LocalState,
    path: Path,
    peer_device_id: str,
    message: str,
    *,
    accept_key_change: bool = False,
    http: httpx.Client | None = None,
) -> None:
    flush_outbox(state, path, http=http)
    peer = fetch_and_pin(
        state,
        peer_device_id,
        accept_key_change=accept_key_change,
        http=http,
    )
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
    save_state(path, state)
    flush_outbox(state, path, http=http)
    print(
        f"queued encrypted message {envelope.client_message_id} "
        f"(session={envelope.session_id}, n={envelope.message_number})"
    )


def sync_messages(
    state: LocalState,
    path: Path,
    *,
    http: httpx.Client | None = None,
) -> None:
    client = relay_for(state, http=http)
    result = client.inbox(cursor=0, limit=100)
    raw_messages = list(result.get("messages", []))
    if not raw_messages:
        print("inbox is empty")
        return

    for raw in raw_messages:
        server_message_id = int(raw["message_id"])
        if server_message_id in state.processed_server_message_ids:
            client.ack(server_message_id)
            continue
        envelope = EncryptedEnvelope.from_dict(dict(raw))
        peer = fetch_and_pin(state, envelope.sender_device_id, http=http)
        session = state.sessions.get(envelope.session_id)
        if session is None:
            if envelope.session_init is None:
                raise RuntimeError(
                    f"message {server_message_id} references unknown session without session_init"
                )
            session = SessionState.accept(state.identity, peer, envelope.session_init)
            state.sessions[session.session_id] = session
            state.active_session_by_peer[peer.device_id] = session.session_id
        plaintext = session.decrypt(envelope).decode("utf-8", errors="replace")
        state.remember_processed(server_message_id)
        # Save the ratchet advancement before acknowledging removal from the relay.
        save_state(path, state)
        print(f"<{envelope.sender_device_id}> {plaintext}")
        client.ack(server_message_id)
    save_state(path, state)


def show_status(state: LocalState) -> None:
    print(f"device: {state.identity.device_id}")
    print(f"server: {state.server_url or '<not registered>'}")
    print(f"pinned peers: {', '.join(sorted(state.pinned_peers)) or '<none>'}")
    print(f"sessions: {len(state.sessions)}")
    print(f"pending outbox envelopes: {len(state.outbox)}")
    print(f"processed server message IDs retained: {len(state.processed_server_message_ids)}")


def relay_for(state: LocalState, *, http: httpx.Client | None = None) -> RelayClient:
    if not state.server_url or not state.bearer_token:
        raise RuntimeError("device is not registered; run register first")
    return RelayClient(state.server_url, state.bearer_token, http=http)


if __name__ == "__main__":
    main()
