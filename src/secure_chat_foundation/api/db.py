"""Database engine, sessions and schema migrations (Alembic).

Production runs ``secure-chat-admin migrate`` as a separate step before a new
release starts. The relay itself only checks that the schema is current, so it
can connect as a role without DDL rights. Development migrates on startup.
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session, sessionmaker

from .models import Base

MIGRATIONS_LOCATION = "secure_chat_foundation.api:migrations"


class SchemaOutdated(RuntimeError):
    """The database schema does not match what this relay version needs."""


def create_database_engine(database_url: str) -> Engine:
    # hide_parameters: a database error must not copy bound values (token digests,
    # ciphertext) into an exception message, and from there into the logs.
    if database_url.startswith("sqlite"):
        return create_engine(
            database_url, connect_args={"check_same_thread": False}, hide_parameters=True
        )
    return create_engine(
        database_url,
        hide_parameters=True,
        # Fail in 5 s when the database does not answer, instead of the operating
        # system's TCP timeout (75 s on macOS, about 2 minutes on Linux) per request.
        connect_args={"connect_timeout": 5},
        # Survive a database restart without handing the app a dead connection.
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        pool_recycle=1800,
    )


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def alembic_config(connection: Connection | None = None) -> Config:
    config = Config()
    config.set_main_option("script_location", MIGRATIONS_LOCATION)
    config.attributes["connection"] = connection
    return config


def head_revision() -> str:
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    if head is None:
        raise RuntimeError("no migrations found")
    return head


def current_revision(connection: Connection) -> str | None:
    return MigrationContext.configure(connection).get_current_revision()


def migrate(engine: Engine) -> tuple[str | None, str]:
    """Upgrade to the newest schema; return (revision before, revision after)."""
    with engine.begin() as connection:
        before = current_revision(connection)
        if before is None and _has_relay_tables(connection):
            # Built by create_all() (v1 or v2.0.0a0) before migrations existed. Its
            # constraint names differ from the ones migrations expect, so stamping it
            # would hide drift that breaks a later migration.
            raise SchemaOutdated(
                "the database has relay tables but no migration history: it was created "
                "before v2.0.0a1 introduced migrations. Back up what you need, then recreate "
                "it (delete the SQLite file in development) and run `secure-chat-admin migrate`."
            )
        command.upgrade(alembic_config(connection), "head")
        return before, current_revision(connection) or ""


def check_schema(engine: Engine) -> None:
    head = head_revision()
    with engine.connect() as connection:
        current = current_revision(connection)
    if current != head:
        raise SchemaOutdated(
            f"database schema is at revision {current or 'none'}, this relay needs {head}: "
            "back up the database, then run `secure-chat-admin migrate`"
        )


def initialise_database(engine: Engine, *, auto_migrate: bool = True) -> None:
    if auto_migrate:
        migrate(engine)
    check_schema(engine)


def _has_relay_tables(connection: Connection) -> bool:
    return bool(set(inspect(connection).get_table_names()) & set(Base.metadata.tables))


def session_dependency(factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    session = factory()
    try:
        yield session
    finally:
        session.close()


def ping(session: Session) -> Any:
    """A round trip to the database, for the readiness probe."""
    return session.connection().exec_driver_sql("SELECT 1").scalar()
