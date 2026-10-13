"""Operator commands for the relay: ``secure-chat-admin``.

These run directly against the relay database (``SECURE_CHAT_DATABASE_URL``),
so they are for the operator's machine or a scheduled job, never for clients.
"""

from __future__ import annotations

import argparse

from secure_chat_foundation.config import Settings

from .db import create_database_engine, create_session_factory, initialise_database
from .models import Device
from .retention import purge_expired
from .revocation import OPERATOR_REASONS, revoke_device


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-chat-admin",
        description="Operator commands for the Secure Chat relay database.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    purge = subparsers.add_parser(
        "purge", help="expire undelivered ciphertext and delete old tombstones"
    )
    purge.add_argument("--undelivered-ttl-days", type=_positive_int, default=None)
    purge.add_argument("--tombstone-ttl-days", type=_positive_int, default=None)
    revoke = subparsers.add_parser(
        "revoke-device", help="revoke a lost or compromised device (permanent)"
    )
    revoke.add_argument("device_id")
    revoke.add_argument("--reason", choices=OPERATOR_REASONS, required=True)
    return parser


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1 day")
    return number


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    settings = Settings.from_env()
    engine = create_database_engine(settings.database_url)
    initialise_database(engine)
    factory = create_session_factory(engine)
    try:
        if args.command == "purge":
            with factory() as session:
                result = purge_expired(
                    session,
                    undelivered_ttl_days=(
                        settings.undelivered_ttl_days
                        if args.undelivered_ttl_days is None
                        else args.undelivered_ttl_days
                    ),
                    tombstone_ttl_days=(
                        settings.tombstone_ttl_days
                        if args.tombstone_ttl_days is None
                        else args.tombstone_ttl_days
                    ),
                )
            print(
                f"expired undelivered messages: {result.expired_undelivered}; "
                f"deleted tombstones: {result.deleted_tombstones}"
            )
        elif args.command == "revoke-device":
            with factory() as session:
                device = session.get(Device, args.device_id)
                if device is None:
                    raise SystemExit(f"error: no device {args.device_id!r}")
                if device.revoked:
                    print(f"{args.device_id} was already revoked ({device.revoked_reason})")
                    return
                purged = revoke_device(
                    session, device, revoked_by="operator", reason=args.reason
                )
            print(f"revoked {args.device_id}; purged {purged} queued message(s)")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
