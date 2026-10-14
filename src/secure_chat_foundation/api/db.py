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
# The first migration creates the schema that v2.0.0a0 built with create_all().
BASELINE_REVISION = "0001"
# Columns that v1 lacked; an unversioned database without them predates v2.
V2_REQUIRED_COLUMNS: dict[str, frozenset[str]] = {
    "encrypted_messages": frozenset({"envelope_sha256", "disposition", "purged_at"}),
    "devices": frozenset({"revoked_at", "revoked_reason"}),
}


class SchemaOutdated(RuntimeError):
    """The database schema does not match what this relay version needs."""


def create_database_engine(database_url: str) -> Engine:
    if database_url.startswith("sqlite"):
        return create_engine(database_url, connect_args={"check_same_thread": False})
    return create_engine(
        database_url,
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
            _adopt_unversioned_schema(connection)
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


def _adopt_unversioned_schema(connection: Connection) -> None:
    """Stamp a v2.0.0a0 database (made by create_all) at the baseline; refuse v1 schemas."""
    inspector = inspect(connection)
    tables = set(inspector.get_table_names())
    problems: list[str] = sorted(
        f"table {name!r} is missing" for name in set(Base.metadata.tables) - tables
    )
    for table, required in V2_REQUIRED_COLUMNS.items():
        if table not in tables:
            continue
        present = {column["name"] for column in inspector.get_columns(table)}
        missing = sorted(required - present)
        if missing:
            problems.append(f"table {table!r} lacks {', '.join(missing)}")
    if problems:
        raise SchemaOutdated(
            f"database schema predates v2 ({'; '.join(problems)}). It cannot be migrated: "
            "back up the database, then recreate it (delete the SQLite file in development)."
        )
    command.stamp(alembic_config(connection), BASELINE_REVISION)


def session_dependency(factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    session = factory()
    try:
        yield session
    finally:
        session.close()


def ping(session: Session) -> Any:
    """A round trip to the database, for the readiness probe."""
    return session.connection().exec_driver_sql("SELECT 1").scalar()
