"""Schema migrations: what production runs (`secure-chat-admin migrate`) before a release."""

from __future__ import annotations

import uuid

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import func, insert, select, text
from sqlalchemy.exc import DBAPIError

from secure_chat_foundation.api import admin
from secure_chat_foundation.api.db import (
    SchemaOutdated,
    alembic_config,
    create_database_engine,
    create_session_factory,
    head_revision,
    initialise_database,
    migrate,
)
from secure_chat_foundation.api.models import AuditEvent, Base, Device, EncryptedMessage


@pytest.fixture
def engine(database_url):
    engine = create_database_engine(database_url)
    yield engine
    engine.dispose()


def test_migrations_build_exactly_the_schema_the_models_describe(engine):
    assert migrate(engine) == (None, head_revision())
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []
    # Running it again is a no-op, so every deploy can run it.
    assert migrate(engine) == (head_revision(), head_revision())


def test_every_migration_can_be_undone_and_redone(engine):
    migrate(engine)
    with engine.begin() as connection:
        command.downgrade(alembic_config(connection), "base")
    assert migrate(engine) == (None, head_revision())


def test_a_database_without_migration_history_is_refused_untouched(engine):
    # v1 and v2.0.0a0 built their schema with create_all(). Their constraint names
    # differ from the migrations' (on PostgreSQL: devices_pkey, not pk_devices), so
    # stamping such a database would hide drift that breaks a later migration.
    Base.metadata.create_all(engine)
    with create_session_factory(engine)() as session:
        session.add(
            Device(
                id="alice-device",
                agreement_public_key_b64="a" * 43,
                signing_public_key_b64="b" * 43,
                bundle_signature_b64="c" * 86,
                token_hash="d" * 64,
            )
        )
        session.commit()

    with pytest.raises(SchemaOutdated, match="no migration history"):
        migrate(engine)
    with create_session_factory(engine)() as session:
        assert session.scalar(select(func.count()).select_from(Device)) == 1


def test_a_v1_database_is_refused_with_upgrade_guidance(engine):
    # v1's own table, with none of the columns migrations expect.
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE encrypted_messages (id INTEGER PRIMARY KEY, "
                "ciphertext_b64 TEXT NOT NULL)"
            )
        )
    with pytest.raises(SchemaOutdated, match="before v2.0.0a1"):
        initialise_database(engine)


def test_a_relay_that_may_not_migrate_refuses_an_old_schema(engine):
    with pytest.raises(SchemaOutdated, match="secure-chat-admin migrate"):
        initialise_database(engine, auto_migrate=False)
    migrate(engine)
    initialise_database(engine, auto_migrate=False)


def test_the_admin_migrate_command(database_url, monkeypatch, capsys):
    monkeypatch.setenv("SECURE_CHAT_DATABASE_URL", database_url)
    admin.main(["migrate"])
    assert f"upgraded from empty to {head_revision()}" in capsys.readouterr().out
    admin.main(["migrate"])
    assert "is current" in capsys.readouterr().out


def test_operator_commands_do_not_change_the_schema_in_production(database_url, monkeypatch):
    monkeypatch.setenv("SECURE_CHAT_DATABASE_URL", database_url)
    monkeypatch.setenv("SECURE_CHAT_ENV", "production")
    with pytest.raises(SystemExit, match="run `secure-chat-admin migrate`"):
        admin.main(["purge"])


PAST_32_BITS = 2**31 + 5


def _row(model, *, number: int, **fields):
    if model is AuditEvent:
        return AuditEvent(event_type="probe", outcome="success", **fields)
    return EncryptedMessage(
        client_message_id=str(uuid.UUID(int=number)),
        version=1,
        session_id=str(uuid.UUID(int=0)),
        sender_device_id="alice-device",
        recipient_device_id="alice-device",
        message_number=number,
        **fields,
    )


@pytest.mark.parametrize("model", [EncryptedMessage, AuditEvent])
def test_ids_keep_counting_past_32_bits(engine, model):
    # Both tables only grow, and the API accepts 64-bit IDs.
    migrate(engine)
    with create_session_factory(engine)() as session:
        session.add(
            Device(
                id="alice-device",
                agreement_public_key_b64="a" * 43,
                signing_public_key_b64="b" * 43,
                bundle_signature_b64="c" * 86,
                token_hash="d" * 64,
            )
        )
        session.add(_row(model, number=0, id=PAST_32_BITS))
        session.commit()
        if engine.dialect.name == "postgresql":
            # An explicit ID does not move the sequence; move it as if it had been used.
            session.execute(
                text("SELECT setval(pg_get_serial_sequence(:table, 'id'), :value)"),
                {"table": model.__tablename__, "value": PAST_32_BITS},
            )
        generated = _row(model, number=1)
        session.add(generated)
        session.commit()
        assert generated.id == PAST_32_BITS + 1


def test_the_audit_log_is_append_only(engine):
    # A compromised relay must not be able to rewrite or erase its own trail.
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(
            insert(AuditEvent).values(event_type="device_revoked", outcome="self:compromised")
        )
    for statement in ("UPDATE audit_events SET outcome = 'forged'", "DELETE FROM audit_events"):
        with pytest.raises(DBAPIError, match="append-only"):
            with engine.begin() as connection:
                connection.execute(text(statement))
    with engine.connect() as connection:
        assert connection.scalars(select(AuditEvent.outcome)).all() == ["self:compromised"]
