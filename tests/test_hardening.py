"""Production hardening: invite-only registration, probes, headers, logs and limits."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from starlette.websockets import WebSocketDisconnect

from secure_chat_foundation.api import app as relay_app
from secure_chat_foundation.api import rate_limit
from secure_chat_foundation.api import websockets as relay_sockets
from secure_chat_foundation.api.app import create_app, uvicorn_options
from secure_chat_foundation.api.db import create_database_engine, migrate
from secure_chat_foundation.api.logs import REQUEST_ID, JsonFormatter, logging_config
from secure_chat_foundation.api.middleware import BodySizeLimit, EdgeMiddleware
from secure_chat_foundation.api.models import AuditEvent, EncryptedMessage, utc_now
from secure_chat_foundation.api.retention import PurgeResult
from secure_chat_foundation.api.routers import health
from secure_chat_foundation.api.websockets import ConnectionManager
from secure_chat_foundation.config import Settings
from secure_chat_foundation.crypto.identity import IdentityKeyPair
from secure_chat_foundation.crypto.session import SessionState
from secure_chat_foundation.wire import INVITE_TOKEN_HEADER

from relay_helpers import INVITE, auth, bundle


def test_registration_needs_the_invite_token(invite_only):
    missing = invite_only.post("/v1/devices/register", json=bundle("alice-device"))
    wrong = invite_only.post(
        "/v1/devices/register",
        json=bundle("alice-device"),
        headers={INVITE_TOKEN_HEADER: INVITE[:-1] + "b"},
    )
    assert (missing.status_code, wrong.status_code) == (403, 403)
    right = invite_only.post(
        "/v1/devices/register",
        json=bundle("alice-device"),
        headers={INVITE_TOKEN_HEADER: INVITE},
    )
    assert right.status_code == 201, right.text


def test_without_an_invite_the_body_is_never_validated(invite_only):
    # Malformed bodies and taken device IDs both get the same 403, so an outsider
    # can neither probe validation nor learn which device IDs exist.
    assert invite_only.post("/v1/devices/register", json={"device_id": "x"}).status_code == 403
    invite_only.post(
        "/v1/devices/register",
        json=bundle("alice-device"),
        headers={INVITE_TOKEN_HEADER: INVITE},
    )
    taken = invite_only.post("/v1/devices/register", json=bundle("alice-device"))
    assert taken.status_code == 403


def test_malformed_json_is_refused_by_the_invite_gate_not_the_parser(make_settings):
    # FastAPI decodes a JSON body before it runs dependencies, so a gate written as
    # a dependency let malformed JSON through to a detailed parser error, unaudited
    # and without the registration rate limit.
    settings = make_settings(invite_token=INVITE, registration_rate_limit=3)
    with TestClient(create_app(settings)) as client:
        statuses = [
            client.post(
                "/v1/devices/register",
                content=b'{"device_id": ',
                headers={"content-type": "application/json"},
            ).status_code
            for _ in range(4)
        ]
        with client.app.state.session_factory() as session:
            denied = session.scalars(
                select(AuditEvent.outcome).where(AuditEvent.outcome == "denied_invite")
            ).all()
    assert statuses == [403, 403, 403, 429]
    assert len(denied) == 3


def test_with_an_invite_bad_bodies_still_get_validation_errors(invite_only):
    malformed = invite_only.post(
        "/v1/devices/register",
        content=b"not json",
        headers={"content-type": "application/json", INVITE_TOKEN_HEADER: INVITE},
    )
    assert malformed.status_code == 422
    body = bundle("alice-device")
    body["bundle_signature_b64"] = bundle("mallory-device")["bundle_signature_b64"]
    forged = invite_only.post(
        "/v1/devices/register", json=body, headers={INVITE_TOKEN_HEADER: INVITE}
    )
    assert forged.status_code == 422
    assert forged.json()["detail"][0]["loc"][0] == "body"


def test_refused_invites_are_audited(invite_only):
    invite_only.post("/v1/devices/register", json=bundle("alice-device"))
    with invite_only.app.state.session_factory() as session:
        outcomes = session.scalars(
            select(AuditEvent.outcome).where(AuditEvent.event_type == "device_registered")
        ).all()
    assert outcomes == ["denied_invite"]


def test_registration_has_its_own_tight_rate_limit(make_settings):
    with TestClient(create_app(make_settings(registration_rate_limit=2))) as client:
        responses = [
            client.post("/v1/devices/register", json=bundle(f"device-{index}"))
            for index in range(3)
        ]
    assert [response.status_code for response in responses] == [201, 201, 429]
    refused = responses[-1]
    assert refused.json() == {"detail": "rate limit exceeded"}
    assert 1 <= int(refused.headers["retry-after"]) <= 60


def test_liveness_and_readiness_probes(relay):
    assert relay.http.get("/healthz").json() == {"status": "ok"}
    assert relay.http.get("/readyz").json() == {"status": "ready"}


def test_readiness_fails_closed_without_leaking_details(relay, monkeypatch):
    def unreachable(_session):
        raise OperationalError("SELECT 1", {}, Exception("connection refused to 10.0.0.5"))

    monkeypatch.setattr(health, "ping", unreachable)
    response = relay.http.get("/readyz")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}


def test_every_response_carries_a_request_id_and_no_store_headers(relay):
    response = relay.http.get("/v1/messages/inbox")
    assert response.status_code == 401
    assert len(response.headers["x-request-id"]) == 32
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"

    upstream = relay.http.get("/healthz", headers={"X-Request-ID": "caddy-0f3a"})
    assert upstream.headers["x-request-id"] == "caddy-0f3a"
    forged = relay.http.get("/healthz", headers={"X-Request-ID": "two words"})
    assert forged.headers["x-request-id"] != "two words"


def test_an_unexpected_error_is_a_generic_500_that_keeps_the_request_id(relay, monkeypatch, caplog):
    def bug(_session):
        raise RuntimeError("internal detail at 10.0.0.5")

    monkeypatch.setattr(health, "ping", bug)
    caplog.set_level(logging.ERROR, logger="secure_chat_foundation")
    response = relay.http.get("/readyz", headers={"X-Request-ID": "caddy-5xx"})
    assert response.status_code == 500
    assert response.json() == {"detail": "internal server error"}
    assert response.headers["x-request-id"] == "caddy-5xx"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"

    # The details go to the log, under the ID the client was given.
    [error] = [r for r in caplog.records if r.__dict__.get("event") == "unhandled_error"]
    assert error.__dict__["request_id"] == "caddy-5xx"
    assert "10.0.0.5" in JsonFormatter().format(error)


def test_access_and_audit_logs_are_json_and_hold_no_secrets(make_settings, caplog):
    caplog.set_level(logging.INFO, logger="secure_chat_foundation")
    with TestClient(create_app(make_settings(invite_token=INVITE))) as client:
        registered = client.post(
            "/v1/devices/register",
            json=bundle("alice-device"),
            headers={INVITE_TOKEN_HEADER: INVITE},
        )
        token = registered.json()["bearer_token"]
        assert client.get("/v1/messages/inbox", headers=auth(token)).status_code == 200

    lines = [JsonFormatter().format(record) for record in caplog.records]
    for line in lines:
        assert token not in line
        assert INVITE not in line
    events = [json.loads(line) for line in lines]
    access = [event for event in events if event.get("event") == "http_request"]
    assert {
        "method": "GET",
        "route": "/v1/messages/inbox",
        "status": 200,
    }.items() <= access[-1].items()
    assert access[-1]["request_id"]
    audit = [event for event in events if event.get("event") == "device_registered"]
    assert audit[0]["outcome"] == "success"
    assert audit[0]["device_id"] == "alice-device"


def _log_line(log_format: str, record: logging.LogRecord) -> str | None:
    """A record the way the running relay would write it, or None if it is filtered out."""
    config = logging_config(log_format=log_format, level="INFO")
    handler = config["handlers"]["stdout"]
    filters = [config["filters"][name]["()"]() for name in handler["filters"]]
    if not all(item.filter(record) for item in filters):
        return None
    return config["formatters"][handler["formatter"]]["()"]().format(record)


def test_both_log_formats_carry_the_request_id():
    token = REQUEST_ID.set("caddy-0f3a")
    try:
        lines = []
        for log_format in ("json", "text"):
            record = logging.makeLogRecord({"msg": "request", "status": 200})
            lines.append(_log_line(log_format, record))
    finally:
        REQUEST_ID.reset(token)
    assert json.loads(lines[0])["request_id"] == "caddy-0f3a"
    assert lines[1].endswith("request request_id=caddy-0f3a status=200")


def test_uvicorns_line_with_a_socket_url_is_dropped():
    args = ("203.0.113.7:0", "/v1/ws?ticket=secret")
    record = logging.makeLogRecord({"msg": '%s - "WebSocket %s" 403', "args": args})
    assert _log_line("json", record) is None


def test_oversized_bodies_are_refused_with_or_without_content_length(make_settings):
    with TestClient(create_app(make_settings(max_request_bytes=1024))) as client:
        declared = client.post(
            "/v1/devices/register",
            content=b"{" + b" " * 2048 + b"}",
            headers={"content-type": "application/json"},
        )
        chunked = client.post(
            "/v1/devices/register",
            content=iter([b"{" + b" " * 700, b" " * 700 + b"}"]),
            headers={"content-type": "application/json"},
        )
        malformed = client.post(
            "/v1/devices/register",
            content=b"{}",
            headers={"content-type": "application/json", "content-length": "2x"},
        )
    assert declared.status_code == 413
    assert chunked.status_code == 413
    assert (malformed.status_code, malformed.json()) == (400, {"detail": "invalid Content-Length"})


HTTP = {"type": "http", "method": "POST", "path": "/v1/messages", "headers": []}


def _run_asgi(app, incoming: list[dict]) -> list[dict]:
    """Run an ASGI app on these events, and return what it sent."""
    sent: list[dict] = []

    async def receive() -> dict:
        return incoming.pop(0)

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(app(HTTP, receive, send))
    return sent


def test_after_the_body_limit_nothing_more_is_read_and_the_apps_answer_is_dropped():
    seen: list[str] = []

    async def stubborn(_scope, receive, send):
        for _ in range(3):
            seen.append((await receive())["type"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"accepted"})

    chunk = {"type": "http.request", "body": b"x" * 6, "more_body": True}
    sent = _run_asgi(BodySizeLimit(stubborn, max_bytes=10), [chunk, chunk])
    assert seen == ["http.request", "http.disconnect", "http.disconnect"]
    assert [message.get("status") for message in sent] == [413, None]
    assert b"accepted" not in sent[1]["body"]


def test_a_client_that_leaves_during_its_upload_is_not_an_oversized_body():
    async def reads_once(_scope, receive, _send):
        assert (await receive())["type"] == "http.disconnect"

    assert _run_asgi(BodySizeLimit(reads_once, max_bytes=10), [{"type": "http.disconnect"}]) == []


def test_an_error_after_the_answer_has_started_ends_the_connection():
    # A second answer would corrupt the first; only the server can cut the connection.
    async def breaks_midway(_scope, _receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        raise RuntimeError("the database went away")

    with pytest.raises(RuntimeError, match="went away"):
        _run_asgi(EdgeMiddleware(breaks_midway), [])


def test_uvicorn_runs_with_hardened_options():
    behind_proxy = uvicorn_options(
        Settings(
            host="0.0.0.0",  # noqa: S104 - the container listens on all interfaces
            forwarded_allow_ips="172.30.0.0/24",
            log_format="json",
        )
    )
    assert behind_proxy["host"] == "0.0.0.0"  # noqa: S104
    assert behind_proxy["proxy_headers"] is True
    assert behind_proxy["forwarded_allow_ips"] == "172.30.0.0/24"
    assert behind_proxy["server_header"] is False
    assert behind_proxy["access_log"] is False
    assert behind_proxy["ws_max_size"] == 64 * 1024
    assert behind_proxy["log_config"]["handlers"]["stdout"]["formatter"] == "json"
    # Without a configured proxy, forwarded headers are trusted from loopback only.
    assert uvicorn_options(Settings())["forwarded_allow_ips"] == "127.0.0.1"


def test_finished_rate_limit_windows_are_forgotten(monkeypatch):
    class Clock:
        now = 1000.0

        def monotonic(self) -> float:
            return self.now

    clock = Clock()
    monkeypatch.setattr(rate_limit, "time", clock)
    limiter = rate_limit.FixedWindowLimiter(requests=1, window_seconds=60)
    for host in range(100):
        limiter.check(f"198.51.100.{host}:inbox")
    assert len(limiter) == 100
    clock.now += 61
    limiter.check("203.0.113.7:inbox")
    assert len(limiter) == 1


def test_retry_after_is_never_too_early(monkeypatch):
    # Found by the end-to-end checks: with 39.7 s left the relay said "39", so a
    # client that waited exactly that long was refused again.
    class Clock:
        now = 1000.0

        def monotonic(self) -> float:
            return self.now

    clock = Clock()
    monkeypatch.setattr(rate_limit, "time", clock)
    limiter = rate_limit.FixedWindowLimiter(requests=1, window_seconds=60)
    limiter.check("203.0.113.7:register")
    clock.now += 20.3
    with pytest.raises(rate_limit.RateLimited) as refused:
        limiter.check("203.0.113.7:register")
    retry_after = refused.value.retry_after
    assert retry_after == 40
    clock.now += retry_after
    limiter.check("203.0.113.7:register")


def test_the_relay_purges_expired_ciphertext_on_its_own(make_settings):
    with TestClient(create_app(make_settings(purge_interval_seconds=1))) as client:
        alice = IdentityKeyPair.generate("alice-device")
        bob = IdentityKeyPair.generate("bob-device")
        alice_token = client.post("/v1/devices/register", json=alice.public_bundle().as_dict())
        client.post("/v1/devices/register", json=bob.public_bundle().as_dict())
        envelope = SessionState.initiate(alice, bob.public_bundle()).encrypt(b"never fetched")
        sent = client.post(
            "/v1/messages",
            headers=auth(alice_token.json()["bearer_token"]),
            json=envelope.as_dict(),
        )
        message_id = sent.json()["message_id"]
        factory = client.app.state.session_factory
        with factory() as session:
            row = session.get(EncryptedMessage, message_id)
            assert row is not None
            row.created_at = utc_now().replace(year=utc_now().year - 1)
            session.commit()

        deadline = time.monotonic() + 5
        disposition = None
        while time.monotonic() < deadline and disposition != "expired":
            time.sleep(0.1)
            with factory() as session:
                disposition = session.scalar(
                    select(EncryptedMessage.disposition).where(EncryptedMessage.id == message_id)
                )
    assert disposition == "expired"


def test_a_failed_purge_is_logged_and_tried_again(make_settings, monkeypatch, caplog):
    attempts: list[int] = []

    def purge_once(*_args) -> PurgeResult:
        attempts.append(1)
        if len(attempts) == 1:
            raise OperationalError("DELETE", {}, Exception("the database went away"))
        return PurgeResult(revoked_undelivered=0, expired_undelivered=3, deleted_tombstones=0)

    monkeypatch.setattr(relay_app, "_purge_once", purge_once)
    caplog.set_level(logging.INFO, logger="secure_chat_foundation")
    with TestClient(create_app(make_settings(purge_interval_seconds=1))):
        deadline = time.monotonic() + 5
        while "retention purge finished" not in caplog.text and time.monotonic() < deadline:
            time.sleep(0.05)
    outcomes = [record for record in caplog.records if "retention purge" in record.message]
    assert [record.message for record in outcomes] == [
        "retention purge failed",
        "retention purge finished",
    ]
    assert outcomes[1].__dict__["expired_undelivered"] == 3


def test_a_vanished_socket_fails_neither_the_send_nor_the_revocation():
    class VanishedSocket:
        async def send_json(self, payload):
            raise WebSocketDisconnect(code=1006)

        async def close(self, code, reason):
            raise RuntimeError("the socket is already closed")

    async def scenario() -> None:
        manager = ConnectionManager()
        socket = VanishedSocket()
        assert await manager.register("bob-device", socket)  # type: ignore[arg-type]
        await manager.notify("bob-device", {"type": "message_available", "message_id": 1})
        assert await manager.register("bob-device", socket)  # the stale entry was dropped
        await manager.close_device("bob-device", reason="device revoked")

    asyncio.run(scenario())


def test_a_recipient_that_stops_reading_cannot_stall_the_sender(monkeypatch):
    monkeypatch.setattr(relay_sockets, "NOTIFY_TIMEOUT_SECONDS", 0.05)

    class StalledSocket:
        async def send_json(self, payload):
            await asyncio.sleep(10)

    async def scenario() -> float:
        manager = ConnectionManager()
        socket = StalledSocket()
        assert await manager.register("bob-device", socket)  # type: ignore[arg-type]
        started = time.perf_counter()
        await manager.notify("bob-device", {"type": "message_available", "message_id": 1})
        elapsed = time.perf_counter() - started
        assert await manager.register("bob-device", socket)  # the stalled socket was dropped
        return elapsed

    assert asyncio.run(scenario()) < 1


def test_database_errors_do_not_carry_bound_values(database_url):
    engine = create_database_engine(database_url)
    try:
        migrate(engine)
        insert = text(
            "INSERT INTO devices (id, agreement_public_key_b64, signing_public_key_b64, "
            "bundle_signature_b64, token_hash, revoked, created_at) "
            "VALUES (:id, 'a', 'b', 'c', :token_hash, false, CURRENT_TIMESTAMP)"
        )
        secret_digest = "f" * 64
        with engine.begin() as connection:
            connection.execute(insert, {"id": "alice-device", "token_hash": secret_digest})
        with pytest.raises(IntegrityError) as raised:
            with engine.begin() as connection:
                connection.execute(insert, {"id": "alice-device", "token_hash": secret_digest})
        assert secret_digest not in str(raised.value)
    finally:
        engine.dispose()


def test_postgres_connections_fail_fast(monkeypatch):
    from secure_chat_foundation.api import db

    captured = {}

    def fake_create_engine(url, **kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(db, "create_engine", fake_create_engine)
    db.create_database_engine("postgresql+psycopg://app@postgres:5432/secure_chat")
    assert captured["connect_args"] == {"connect_timeout": 5}
    assert captured["pool_pre_ping"] is True
    assert captured["hide_parameters"] is True


@pytest.mark.parametrize(
    ("operation", "slow_statement"),
    [
        ("register", "INSERT INTO devices"),
        ("send", "INSERT INTO encrypted_messages"),
        ("revoke", "UPDATE devices"),
        # A read leaves its transaction open: closing the session rolls it back.
        ("inbox", "ROLLBACK"),
    ],
)
def test_a_slow_database_call_does_not_stall_other_requests(
    make_settings, operation, slow_statement
):
    # Measured before the fix: an unrelated /healthz waited the whole 0.5 s of one slow
    # database call, because async handlers ran their database work on the event loop.
    with TestClient(create_app(make_settings())) as client:
        alice = IdentityKeyPair.generate("alice-device")
        bob = IdentityKeyPair.generate("bob-device")
        tokens = [
            client.post("/v1/devices/register", json=key.public_bundle().as_dict()).json()[
                "bearer_token"
            ]
            for key in (alice, bob)
        ]
        reached = threading.Event()

        def stall() -> None:
            reached.set()
            time.sleep(0.5)

        def slow(_conn, _cursor, statement, *_args):
            if statement.lstrip().upper().startswith(slow_statement.upper()):
                stall()

        def slow_rollback(_conn):
            if slow_statement == "ROLLBACK":
                stall()

        engine = client.app.state.session_factory.kw["bind"]
        event.listen(engine, "before_cursor_execute", slow)
        event.listen(engine, "rollback", slow_rollback)

        def operate() -> None:
            if operation == "register":
                client.post("/v1/devices/register", json=bundle("carol-device"))
            elif operation == "send":
                envelope = SessionState.initiate(alice, bob.public_bundle()).encrypt(b"x")
                client.post("/v1/messages", headers=auth(tokens[0]), json=envelope.as_dict())
            elif operation == "revoke":
                client.post("/v1/devices/me/revoke", headers=auth(tokens[1]))
            else:
                client.get("/v1/messages/inbox", headers=auth(tokens[1]))

        worker = threading.Thread(target=operate)
        worker.start()
        assert reached.wait(5)
        started = time.perf_counter()
        assert client.get("/healthz").status_code == 200
        waited = time.perf_counter() - started
        worker.join()
        event.remove(engine, "before_cursor_execute", slow)
        event.remove(engine, "rollback", slow_rollback)
    assert waited < 0.25, f"/healthz waited {waited:.2f} s behind a slow database call"
