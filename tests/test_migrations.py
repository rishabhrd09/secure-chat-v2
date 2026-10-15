"""Schema migrations: what production runs (`secure-chat-admin migrate`) before a release."""

from __future__ import annotations

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import func, select, text

from secure_chat_foundation.api import admin
from secure_chat_foundation.api.db import (
    SchemaOutdated,
    create_database_engine,
    create_session_factory,
    head_revision,
    initialise_database,
    migrate,
)
from secure_chat_foundation.api.models import Base, Device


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
