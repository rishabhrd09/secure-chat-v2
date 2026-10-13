"""SQLAlchemy setup for SQLite-by-default, PostgreSQL-ready storage."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .models import Base

# Columns added in v2.  The project has no migration tool yet, so an older
# database is refused at startup instead of failing later on a missing column.
V2_REQUIRED_COLUMNS: dict[str, frozenset[str]] = {
    "encrypted_messages": frozenset({"envelope_sha256", "disposition", "purged_at"}),
    "devices": frozenset({"revoked_at", "revoked_reason"}),
}


class SchemaOutdated(RuntimeError):
    """The database was created by an older version of the relay."""


def create_database_engine(database_url: str) -> Engine:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    return create_engine(database_url, connect_args=connect_args, future=True)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def initialise_database(engine: Engine) -> None:
    Base.metadata.create_all(engine)
    inspector = inspect(engine)
    for table, required in V2_REQUIRED_COLUMNS.items():
        present = {column["name"] for column in inspector.get_columns(table)}
        missing = sorted(required - present)
        if missing:
            raise SchemaOutdated(
                f"database schema predates v2 (table {table!r} lacks {', '.join(missing)}). "
                "There are no automatic migrations yet: back up the database, then recreate "
                "it (delete the SQLite file in development) before starting the v2 relay."
            )


def session_dependency(factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    session = factory()
    try:
        yield session
    finally:
        session.close()
