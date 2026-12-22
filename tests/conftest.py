"""Shared fixtures: an in-process relay and CLI-level devices that talk to it.

The ``Device`` helper drives the real CLI functions (``register``,
``send_message``, ``sync_messages``) over FastAPI's ``TestClient``, so tests
exercise the same code paths as ``secure-chat-client`` without a network.

Set ``SECURE_CHAT_TEST_DATABASE_URL`` to a PostgreSQL URL (any database the
role may connect to, for example ``.../postgres``) to run every relay test
against PostgreSQL, one throwaway database per test. Otherwise each test gets
its own SQLite file.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.client import api_client, cli
from secure_chat_foundation.client.store import KdfParams, LocalState, StateFile
from secure_chat_foundation.config import Settings

from relay_helpers import ALLOWED_ORIGIN, INVITE, PASSPHRASE, RELAY_URL

# Test-only: the weakest parameters the store accepts, to keep the suite fast.
FAST_TEST_KDF = KdfParams(time_cost=1, memory_cost_kib=8 * 1024, parallelism=1)


@dataclass
class Relay:
    app: FastAPI
    http: TestClient
    database_url: str


@dataclass
class Device:
    device_id: str
    path: Path
    store: StateFile
    state: LocalState
    http: TestClient

    def reload(self) -> LocalState:
        self.state = StateFile(self.path, PASSPHRASE, kdf=FAST_TEST_KDF).load()
        return self.state

    def send(self, peer: Device, text: str) -> None:
        cli.send_message(self.state, self.store, peer.device_id, text, http=self.http)

    def sync(self) -> cli.SyncReport:
        return cli.sync_messages(self.state, self.store, http=self.http)


@pytest.fixture
def database_url(tmp_path: Path) -> Iterator[str]:
    server_url = os.environ.get("SECURE_CHAT_TEST_DATABASE_URL")
    if not server_url:
        yield f"sqlite:///{tmp_path / 'relay.db'}"
        return
    name = f"sc_test_{uuid.uuid4().hex[:16]}"
    admin = create_engine(server_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield make_url(server_url).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def make_settings(database_url: str) -> Callable[..., Settings]:
    """Settings for an in-process test relay; keyword arguments override the defaults."""

    def _make(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "database_url": database_url,
            "allowed_origins": (ALLOWED_ORIGIN,),
            "rate_limit_requests": 100_000,
            "rate_limit_window_seconds": 60,
            "registration_rate_limit": 100_000,
            # No background purge thread unless a test asks for one.
            "purge_interval_seconds": 0,
        }
        values.update(overrides)
        return Settings(**values)

    return _make


@pytest.fixture
def relay_settings() -> dict[str, Any]:
    """Overrides for the relay fixture; a test changes them by parametrizing this name."""
    return {}


@pytest.fixture
def relay(
    make_settings: Callable[..., Settings], database_url: str, relay_settings: dict[str, Any]
) -> Iterator[Relay]:
    app = create_app(make_settings(**relay_settings))
    with TestClient(app) as http:
        yield Relay(app=app, http=http, database_url=database_url)


@pytest.fixture
def invite_only(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    """A relay where registration needs the INVITE token."""
    with TestClient(create_app(make_settings(invite_token=INVITE))) as http:
        yield http


@pytest.fixture
def make_device(tmp_path: Path, relay: Relay):
    def _make(device_id: str) -> Device:
        path = tmp_path / f"{device_id}.json"
        store = StateFile(path, PASSPHRASE, kdf=FAST_TEST_KDF)
        state = store.create(device_id)
        cli.register(state, store, RELAY_URL, http=relay.http)
        return Device(device_id=device_id, path=path, store=store, state=state, http=relay.http)

    return _make


@pytest.fixture
def command(relay: Relay, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Run ``secure-chat-client`` for a device, as its user would, against the relay above."""
    monkeypatch.setattr(api_client.httpx, "Client", lambda **_options: relay.http)
    monkeypatch.setenv(cli.PASSPHRASE_ENV, PASSPHRASE)

    def _run(device: Device, *arguments: str) -> None:
        cli.main(["--state", str(device.path), *arguments])

    return _run


@pytest.fixture
def fast_kdf() -> KdfParams:
    return FAST_TEST_KDF
