"""Client-side transport rules: HTTPS for credentials, and invite-only registration."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from secure_chat_foundation.api.app import create_app
from secure_chat_foundation.client import cli
from secure_chat_foundation.client.api_client import (
    InviteRequired,
    RelayClient,
    require_secure_transport,
)
from secure_chat_foundation.client.store import StateFile

INVITE = "invite-" + "z" * 40
RELAY_URL = "http://testserver"
PASSPHRASE = "correct horse battery staple"


@pytest.mark.parametrize(
    "url",
    [
        "https://relay.example.org",
        "https://relay.example.org:8443/",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://[::1]:8000",
    ],
)
def test_https_or_loopback_is_accepted(url):
    require_secure_transport(url)


@pytest.mark.parametrize(
    "url",
    ["http://relay.example.org", "http://10.0.0.5:8000", "ftp://relay.example.org", "relay"],
)
def test_bearer_tokens_never_travel_over_plain_http(url):
    with pytest.raises(ValueError, match="https"):
        require_secure_transport(url)
    with pytest.raises(ValueError, match="https"):
        RelayClient(url, "token")


@pytest.fixture
def invite_only(make_settings):
    with TestClient(create_app(make_settings(invite_token=INVITE))) as client:
        yield client


@pytest.fixture
def fresh_device(tmp_path, fast_kdf):
    store = StateFile(tmp_path / "carol.json", PASSPHRASE, kdf=fast_kdf)
    return store, store.create("carol-laptop")


def test_cli_registration_needs_the_invite(invite_only, fresh_device):
    store, state = fresh_device
    with pytest.raises(InviteRequired):
        cli.register(state, store, RELAY_URL, http=invite_only)
    cli.register(state, store, RELAY_URL, invite_token=INVITE, http=invite_only)
    assert store.load().bearer_token


def test_cli_reads_the_invite_from_the_environment(invite_only, fresh_device, monkeypatch):
    store, state = fresh_device
    monkeypatch.setenv(cli.INVITE_TOKEN_ENV, INVITE)
    cli.register_interactively(state, store, RELAY_URL, http=invite_only)
    assert store.load().bearer_token
