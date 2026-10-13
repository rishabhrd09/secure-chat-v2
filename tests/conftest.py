"""Shared fixtures: an in-process relay and CLI-level devices that talk to it.

The ``Device`` helper drives the real CLI functions (``register``,
``send_message``, ``sync_messages``) over FastAPI's ``TestClient``, so tests
exercise the same code paths as ``secure-chat-client`` without a network.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.client import cli
from secure_chat_foundation.client.store import KdfParams, LocalState, StateFile
from secure_chat_foundation.config import Settings

RELAY_URL = "http://testserver"
PASSPHRASE = "correct horse battery staple"
# Test-only: the weakest parameters the store accepts, to keep the suite fast.
FAST_TEST_KDF = KdfParams(time_cost=1, memory_cost_kib=8 * 1024, parallelism=1)


@dataclass
class Relay:
    app: FastAPI
    http: TestClient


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
def relay(tmp_path: Path) -> Iterator[Relay]:
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'relay.db'}",
        allowed_origins=("https://chat.test",),
        rate_limit_requests=100_000,
        rate_limit_window_seconds=60,
    )
    app = create_app(settings)
    with TestClient(app) as http:
        yield Relay(app=app, http=http)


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
def fast_kdf() -> KdfParams:
    return FAST_TEST_KDF
