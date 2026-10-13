"""TLS 1.3 mutual-authentication context builders for the optional lab."""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import cast


@dataclass(frozen=True)
class TLSIdentity:
    cert: Path
    key: Path
    ca: Path

    def validate(self) -> None:
        for label, path in (("certificate", self.cert), ("private key", self.key), ("CA", self.ca)):
            if not path.is_file():
                raise FileNotFoundError(f"TLS {label} not found: {path}")


def client_context(identity: TLSIdentity, *, keylog: Path | None = None) -> ssl.SSLContext:
    identity.validate()
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(identity.ca))
    _harden(context, keylog=keylog)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certfile=str(identity.cert), keyfile=str(identity.key))
    return context


def server_context(identity: TLSIdentity, *, keylog: Path | None = None) -> ssl.SSLContext:
    identity.validate()
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(identity.ca))
    _harden(context, keylog=keylog)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certfile=str(identity.cert), keyfile=str(identity.key))
    return context


def _harden(context: ssl.SSLContext, *, keylog: Path | None) -> None:
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_COMPRESSION
    if keylog is not None:
        # Lab-only: key logs reveal live session secrets and must never be enabled in production.
        context.keylog_filename = str(keylog)


def peer_summary(sock: ssl.SSLSocket) -> str:
    certificate = sock.getpeercert() or {}
    common_name = "<unknown>"
    # getpeercert() is loosely typed; these casts document the shapes ssl returns.
    subject = cast(tuple[tuple[tuple[str, str], ...], ...], certificate.get("subject", ()))
    for rdn in subject:
        for key, value in rdn:
            if key == "commonName":
                common_name = value
    alt_names = cast(tuple[tuple[str, str], ...], certificate.get("subjectAltName", ()))
    sans = ", ".join(value for _kind, value in alt_names)
    cipher = sock.cipher()
    cipher_name = cipher[0] if cipher else "<unknown>"
    return f"peer CN={common_name}, SAN=[{sans}], version={sock.version()}, cipher={cipher_name}"
