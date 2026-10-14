"""v2 baseline: devices, encrypted messages with purge columns, audit events.

This is the schema that v2.0.0a0 created with ``create_all()``.
``secure-chat-admin migrate`` stamps such a database at this revision
instead of creating the tables again.

Revision ID: 0001
Revises:
Create Date: 2026-10-14
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "devices",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("agreement_public_key_b64", sa.String(length=64), nullable=False),
        sa.Column("signing_public_key_b64", sa.String(length=64), nullable=False),
        sa.Column("bundle_signature_b64", sa.String(length=128), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=48), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_devices")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_devices_token_hash")),
    )
    op.create_table(
        "encrypted_messages",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("client_message_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("sender_device_id", sa.String(length=64), nullable=False),
        sa.Column("recipient_device_id", sa.String(length=64), nullable=False),
        sa.Column("message_number", sa.Integer(), nullable=False),
        sa.Column("nonce_b64", sa.String(length=32), nullable=True),
        sa.Column("ciphertext_b64", sa.Text(), nullable=True),
        sa.Column("session_init_json", sa.Text(), nullable=True),
        sa.Column("envelope_sha256", sa.String(length=64), nullable=True),
        sa.Column("disposition", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["recipient_device_id"],
            ["devices.id"],
            name=op.f("fk_encrypted_messages_recipient_device_id_devices"),
        ),
        sa.ForeignKeyConstraint(
            ["sender_device_id"],
            ["devices.id"],
            name=op.f("fk_encrypted_messages_sender_device_id_devices"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_encrypted_messages")),
        sa.UniqueConstraint(
            "sender_device_id",
            "client_message_id",
            name="uq_sender_client_message_id",
        ),
        sa.UniqueConstraint(
            "sender_device_id",
            "recipient_device_id",
            "session_id",
            "message_number",
            name="uq_direction_session_message_number",
        ),
    )
    for column in ("purged_at", "recipient_device_id", "sender_device_id", "session_id"):
        op.create_index(op.f(f"ix_encrypted_messages_{column}"), "encrypted_messages", [column])
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("actor_device_id", sa.String(length=64), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_events")),
    )
    for column in ("actor_device_id", "event_type"):
        op.create_index(op.f(f"ix_audit_events_{column}"), "audit_events", [column])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("encrypted_messages")
    op.drop_table("devices")
