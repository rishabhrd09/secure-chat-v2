"""Minimal relational model for a server-blind ciphertext relay."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now() -> datetime:
    return datetime.now(UTC)


# Deterministic constraint names, so migrations can refer to them on every database.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


# Row IDs for tables that only grow: 64-bit, like the API's IDs. SQLite generates IDs
# only for a column declared exactly INTEGER, which is 64-bit there anyway.
GrowingId = BigInteger().with_variant(Integer(), "sqlite")


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agreement_public_key_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    signing_public_key_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    bundle_signature_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # "<who>:<why>", for example "self:compromised" or "operator:lost".
    revoked_reason: Mapped[str | None] = mapped_column(String(48), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EncryptedMessage(Base):
    __tablename__ = "encrypted_messages"
    __table_args__ = (
        UniqueConstraint(
            "sender_device_id",
            "client_message_id",
            name="uq_sender_client_message_id",
        ),
        UniqueConstraint(
            "sender_device_id",
            "recipient_device_id",
            "session_id",
            "message_number",
            name="uq_direction_session_message_number",
        ),
    )

    id: Mapped[int] = mapped_column(GrowingId, primary_key=True, autoincrement=True)
    client_message_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    session_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    sender_device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id"), nullable=False, index=True
    )
    recipient_device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id"), nullable=False, index=True
    )
    message_number: Mapped[int] = mapped_column(Integer, nullable=False)
    # Content columns are nulled once the message is delivered, rejected or expired.
    nonce_b64: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ciphertext_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    session_init_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # SHA-256 of the canonical envelope; keeps idempotency working after the purge.
    envelope_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    disposition: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    purged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )


# A message that still waits for its recipient: neither acknowledged nor expired.
UNDELIVERED = (EncryptedMessage.acknowledged_at.is_(None), EncryptedMessage.purged_at.is_(None))


class AuditEvent(Base):
    """Append-only: a database trigger refuses UPDATE and DELETE (migration 0002)."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(GrowingId, primary_key=True, autoincrement=True)
    actor_device_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
