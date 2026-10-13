"""CLI for the optional TLS 1.3 / mTLS learning lab."""

from __future__ import annotations

import argparse
from pathlib import Path

from .contexts import TLSIdentity
from .peer import connect_once, serve_downgrade_once, serve_once


def _identity(args: argparse.Namespace) -> TLSIdentity:
    return TLSIdentity(cert=args.cert, key=args.key, ca=args.ca)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secure-chat-tls")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="serve one TLS 1.3 mTLS echo exchange")
    _add_identity(serve)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=12326)
    serve.add_argument("--keylog", type=Path)
    serve.add_argument("--timeout", type=float, default=60.0)

    connect = subparsers.add_parser("connect", help="connect and verify the server hostname")
    _add_identity(connect)
    connect.add_argument("--connect-host", default="127.0.0.1")
    connect.add_argument("--server-name", default="bob.local")
    connect.add_argument("--port", type=int, default=12326)
    connect.add_argument("--message", default="hello over TLS")
    connect.add_argument("--legacy-cleartext-fallback", action="store_true")
    connect.add_argument("--keylog", type=Path)
    connect.add_argument("--timeout", type=float, default=10.0)

    downgrade = subparsers.add_parser(
        "downgrade-server", help="local-only STARTTLS stripping demonstration"
    )
    downgrade.add_argument("--host", default="127.0.0.1")
    downgrade.add_argument("--port", type=int, default=12326)
    return parser


def _add_identity(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cert", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.command == "serve":
        print(
            serve_once(
                _identity(args),
                host=args.host,
                port=args.port,
                keylog=args.keylog,
                timeout=args.timeout,
            )
        )
    elif args.command == "connect":
        print(
            connect_once(
                _identity(args),
                connect_host=args.connect_host,
                server_name=args.server_name,
                port=args.port,
                message=args.message,
                strict=not args.legacy_cleartext_fallback,
                keylog=args.keylog,
                timeout=args.timeout,
            )
        )
    else:
        print(serve_downgrade_once(host=args.host, port=args.port))


if __name__ == "__main__":
    main()
