"""64-bit message and audit IDs; an append-only audit log.

On PostgreSQL the ID columns and their sequences become BIGINT; this rewrites
both tables, which is quick at this project's size. SQLite's INTEGER keys are
already 64-bit.

A trigger refuses UPDATE and DELETE on audit_events for every role, so a
compromised relay cannot rewrite or erase its own trail. A REVOKE would not do:
a restore recreates the table, and the owner's default privileges would grant
the relay those rights again. The relay's role cannot TRUNCATE either; the
schema owner can, which is the deliberate way to clear the log.

Revision ID: 0002
Revises: 0001
Create Date: 2026-10-15
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

GROWING_TABLES = ("encrypted_messages", "audit_events")


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table in GROWING_TABLES:
            op.alter_column(table, "id", type_=sa.BigInteger(), existing_type=sa.Integer())
            # A serial column's sequence has its own type, capped at 2**31 - 1.
            op.execute(f"ALTER SEQUENCE {table}_id_seq AS bigint")
        op.execute(
            """
            CREATE FUNCTION audit_events_append_only() RETURNS trigger
            LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'audit_events is append-only';
            END
            $$
            """
        )
        op.execute(
            """
            CREATE TRIGGER audit_events_append_only
            BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()
            """
        )
        return
    for action in ("UPDATE", "DELETE"):
        op.execute(
            f"""
            CREATE TRIGGER audit_events_no_{action.lower()}
            BEFORE {action} ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END
            """
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER audit_events_append_only ON audit_events")
        op.execute("DROP FUNCTION audit_events_append_only()")
        for table in GROWING_TABLES:
            op.execute(f"ALTER SEQUENCE {table}_id_seq AS integer")
            op.alter_column(table, "id", type_=sa.Integer(), existing_type=sa.BigInteger())
        return
    for action in ("update", "delete"):
        op.execute(f"DROP TRIGGER audit_events_no_{action}")
