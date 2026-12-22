"""End-to-end CLI flows against the in-process relay."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import select, update

from secure_chat_foundation.api.models import Device as DeviceRow
from secure_chat_foundation.api.models import EncryptedMessage, utc_now
from secure_chat_foundation.client import api_client, cli
from secure_chat_foundation.client.api_client import RelayClient, RelayUnavailable
from secure_chat_foundation.client.store import StateFile
from secure_chat_foundation.crypto.identity import IdentityKeyPair, safety_number
from secure_chat_foundation.crypto.session import SessionState

from relay_helpers import PASSPHRASE, RELAY_URL, auth


def test_cli_round_trip_and_reply(make_device, relay, capsys):
    alice = make_device("alice-device")
    bob = make_device("bob-device")

    alice.send(bob, "hello bob")
    with relay.app.state.session_factory() as session:
        stored = session.scalars(select(EncryptedMessage)).all()
    assert len(stored) == 1
    assert "hello bob" not in (stored[0].ciphertext_b64 or "")

    bob.sync()
    assert "<alice-device> hello bob" in capsys.readouterr().out

    bob.send(alice, "hi alice")
    alice.sync()
    assert "<bob-device> hi alice" in capsys.readouterr().out


@pytest.mark.parametrize("relay_settings", [{"inbox_page_bytes": 1}])
def test_sync_keeps_paging_when_pages_are_capped_by_size(make_device):
    # One message per page: a short page does not mean the inbox is empty.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    for index in range(3):
        alice.send(bob, f"message {index}")
    report = bob.sync()
    assert [text for _sender, text in report.delivered] == ["message 0", "message 1", "message 2"]


def test_a_message_the_relay_refuses_does_not_block_later_ones(make_device, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    # Over the relay's 128 KiB ciphertext limit: refused for good (413).
    with pytest.raises(RuntimeError, match="413"):
        alice.send(bob, "x" * (130 * 1024))
    assert alice.reload().outbox == []

    # The refused message carried the session start, so the next send starts a new
    # session; otherwise Bob could not decrypt anything that follows.
    alice.send(bob, "small enough")
    bob.sync()
    assert "<alice-device> small enough" in capsys.readouterr().out
    assert bob.reload().quarantine == []


def test_a_refused_message_in_a_running_session_leaves_only_a_gap(make_device):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "first")
    with pytest.raises(RuntimeError, match="413"):
        alice.send(bob, "x" * (130 * 1024))
    alice.send(bob, "second")
    assert len(alice.reload().sessions) == 1
    report = bob.sync()
    assert [text for _sender, text in report.delivered] == ["first", "second"]
    assert report.missing == {"alice-device": 1}


# --- keys: first contact, a change, and a relay that lies ---------------------------------


def _number(first, second) -> str:
    return safety_number(
        first.state.identity.public_bundle(), second.state.identity.public_bundle()
    )


def _replace_keys(relay, device_id: str) -> IdentityKeyPair:
    """The relay hands out other, validly self-signed keys under a name it already knows."""
    impostor = IdentityKeyPair.generate(device_id)
    bundle = impostor.public_bundle()
    with relay.app.state.session_factory() as db:
        row = db.get(DeviceRow, device_id)
        assert row is not None
        row.agreement_public_key_b64 = bundle.agreement_public_key_b64
        row.signing_public_key_b64 = bundle.signing_public_key_b64
        row.bundle_signature_b64 = bundle.bundle_signature_b64
        db.commit()
    return impostor


def test_first_contact_shows_the_same_safety_number_to_both_once(make_device, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "hi")
    assert _number(alice, bob) in capsys.readouterr().out
    bob.sync()
    assert _number(alice, bob) in capsys.readouterr().out

    alice.send(bob, "again")
    bob.sync()
    assert "safety number" not in capsys.readouterr().out


def test_a_changed_key_stops_the_message_and_shows_what_to_compare(make_device, relay, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "hi")
    pinned = alice.state.pinned_peers["bob-device"]
    impostor = _replace_keys(relay, "bob-device")
    number = safety_number(alice.state.identity.public_bundle(), impostor.public_bundle())
    capsys.readouterr()

    with pytest.raises(cli.PeerKeyChanged) as refused:
        alice.send(bob, "secret")
    assert number in str(refused.value)
    assert "fingerprint bob-device --accept-key-change" in str(refused.value)
    assert alice.reload().pinned_peers["bob-device"] == pinned
    assert alice.state.outbox == []


def test_only_the_fingerprint_command_accepts_a_changed_key(make_device, relay, command, capsys):
    alice, bob, carol = (make_device(f"{name}-device") for name in ("alice", "bob", "carol"))
    alice.send(bob, "hi")
    alice.send(carol, "hi")
    impostor = _replace_keys(relay, "bob-device").public_bundle()
    capsys.readouterr()

    # `send` used to accept it as well, and pinned the new keys without showing any number.
    with pytest.raises(SystemExit) as usage:
        command(alice, "send", "bob-device", "secret", "--accept-key-change")
    assert usage.value.code == 2
    with pytest.raises(SystemExit) as refused:
        command(alice, "fingerprint", "bob-device")
    assert refused.value.code == 1

    command(alice, "fingerprint", "bob-device", "--accept-key-change")
    number = safety_number(alice.state.identity.public_bundle(), impostor)
    assert number in capsys.readouterr().out
    state = alice.reload()
    assert state.pinned_peers["bob-device"] == impostor
    # Nothing may still be encrypted with Bob's old keys; Carol is not affected.
    assert [session.peer_device_id for session in state.sessions.values()] == ["carol-device"]
    assert set(state.active_session_by_peer) == {"carol-device"}


def test_keys_of_another_device_are_refused(make_device, monkeypatch):
    # A relay that answers a lookup for Bob with Mallory's valid keys would let her read it.
    alice, bob, mallory = (make_device(f"{n}-device") for n in ("alice", "bob", "mallory"))
    lie = mallory.state.identity.public_bundle()
    monkeypatch.setattr(RelayClient, "get_bundle", lambda _self, _device_id: lie)
    with pytest.raises(ValueError, match="another device"):
        alice.send(bob, "for bob only")
    assert alice.state.pinned_peers == {} and alice.state.outbox == []


@pytest.mark.parametrize(
    "name", ["Bob-Device", "bo", "-bob", "bob device", "bob|x", "../me", "böb"]
)
def test_unusable_and_look_alike_names_are_refused_before_anything_is_sent(
    make_device, command, capsys, name
):
    alice = make_device("alice-device")
    for arguments in (["init", name], ["fingerprint", name], ["send", name, "hi"]):
        with pytest.raises(SystemExit) as usage:
            command(alice, *arguments)
        assert usage.value.code == 2
    assert "is not a device name" in capsys.readouterr().err


def test_a_look_alike_sender_from_the_relay_is_quarantined(make_device, monkeypatch):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    envelope = SessionState.initiate(
        IdentityKeyPair.generate("Alice-Device"), bob.state.identity.public_bundle()
    ).encrypt(b"it is me")
    page = {"messages": [{**envelope.as_dict(), "message_id": 7}], "next_cursor": 7}
    pages = iter([page, {}] * 2)
    monkeypatch.setattr(RelayClient, "inbox", lambda _self, **_page: next(pages))
    monkeypatch.setattr(RelayClient, "ack", lambda *_args, **_kwargs: None)
    for _again in range(2):  # it comes again when the refusal does not reach the relay
        report = bob.sync()
        assert [record.reason for record in report.quarantined] == ["malformed"]
    assert len(bob.state.quarantine) == 1
    assert alice.device_id not in bob.state.pinned_peers


# --- conversations that lost messages -----------------------------------------------------


def _expire_waiting(relay) -> None:
    with relay.app.state.session_factory() as db:
        db.execute(
            update(EncryptedMessage)
            .where(EncryptedMessage.purged_at.is_(None))
            .values(
                ciphertext_b64=None,
                nonce_b64=None,
                session_init_json=None,
                purged_at=utc_now(),
                disposition="expired",
            )
        )
        db.commit()


@pytest.mark.parametrize("lost", [1, 52])
def test_a_conversation_recovers_after_its_messages_expired(make_device, relay, capsys, lost):
    # One lost message is enough when it is the first, which starts the session. Later on
    # it takes more than the ratchet may skip. Before, nothing could repair either.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    if lost > 1:
        alice.send(bob, "hello")
        bob.sync()
    for index in range(lost):
        alice.send(bob, f"lost {index}")
    _expire_waiting(relay)
    alice.send(bob, "you cannot read this")
    capsys.readouterr()
    assert bob.sync().delivered == []
    # Bob learns what to ask for, in words he can pass on.
    assert "send bob-device --new-session" in capsys.readouterr().out

    cli.send_message(
        alice.state,
        alice.store,
        "bob-device",
        "can you read this?",
        new_session=True,
        http=alice.http,
    )
    alice.send(bob, "and this?")
    assert [text for _s, text in bob.sync().delivered] == ["can you read this?", "and this?"]
    bob.send(alice, "yes")
    assert [text for _s, text in alice.sync().delivered] == ["yes"]


def test_missing_messages_are_reported_once(make_device, relay, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "first")
    bob.sync()
    # A relay that drops messages, or one that let them expire, used to go unnoticed.
    alice.send(bob, "dropped")
    alice.send(bob, "dropped too")
    _expire_waiting(relay)
    alice.send(bob, "last")
    capsys.readouterr()

    report = bob.sync()
    assert report.missing == {"alice-device": 2}
    assert "2 earlier message(s) from alice-device did not arrive" in capsys.readouterr().out
    alice.send(bob, "one more")
    assert bob.sync().missing == {}


def test_one_peer_cannot_fill_the_state_with_sessions(make_device, monkeypatch):
    monkeypatch.setattr(cli, "MAX_SESSIONS_PER_PEER", 3)
    mallory, alice, bob = (make_device(f"{n}-device") for n in ("mallory", "alice", "bob"))
    bundle = bob.state.identity.public_bundle()
    for index in range(5):
        envelope = SessionState.initiate(mallory.state.identity, bundle).encrypt(b"%d" % index)
        headers = auth(mallory.state.bearer_token)
        sent = mallory.http.post("/v1/messages", headers=headers, json=envelope.as_dict())
        assert sent.status_code == 202
    alice.send(bob, "hello")

    report = bob.sync()
    # New sessions are refused; the old ones stay, so their messages cannot be replayed.
    assert [record.reason for record in report.quarantined] == ["invalid_session_init"] * 2
    assert len(bob.reload().sessions) == 4
    assert ("alice-device", "hello") in report.delivered  # other people are not affected


# --- a relay that is slow, busy or gone ---------------------------------------------------


class _Down(httpx.BaseTransport):
    """The network fails for some requests; the others reach the relay."""

    def __init__(self, relay, *methods: str) -> None:
        self.relay, self.methods = relay, methods

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.method in self.methods:
            raise httpx.ConnectError("[Errno 61] Connection refused", request=request)
        answer = self.relay.http.request(
            request.method, request.url.raw_path.decode(), headers=dict(request.headers)
        )
        return httpx.Response(answer.status_code, json=answer.json())


def test_a_message_written_offline_is_saved_said_so_and_sent_by_the_next_sync(
    make_device, relay, capsys
):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    offline = httpx.Client(transport=_Down(relay, "POST"))
    with pytest.raises(RelayUnavailable, match="your message is saved") as failed:
        cli.send_message(alice.state, alice.store, "bob-device", "later", http=offline)
    assert "Connection refused" in str(failed.value)
    assert len(alice.reload().outbox) == 1

    capsys.readouterr()
    alice.sync()  # used to leave it waiting until the next send
    assert "sent encrypted message" in capsys.readouterr().out
    assert alice.reload().outbox == []
    assert [text for _sender, text in bob.sync().delivered] == ["later"]


def test_waiting_messages_do_not_stop_a_sync(make_device, relay, capsys):
    # The relay may refuse to take more of ours for now; we must still be able to read.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    bob.send(alice, "read me")
    with pytest.raises(RelayUnavailable):
        cli.send_message(
            alice.state,
            alice.store,
            "bob-device",
            "x",
            http=httpx.Client(transport=_Down(relay, "POST")),
        )
    full = pytest.MonkeyPatch()
    with full.context() as patch:
        patch.setattr(RelayClient, "send", _refuse_for_now)
        report = alice.sync()
    assert [text for _sender, text in report.delivered] == ["read me"]
    assert "1 message(s) of yours are still waiting" in capsys.readouterr().out


def _refuse_for_now(_self, _envelope):
    raise RelayUnavailable("the relay cannot take this now (507): too many waiting")


@pytest.mark.parametrize("relay_settings", [{"rate_limit_requests": 20}])
def test_a_flooded_inbox_is_read_to_the_end(make_device, relay, monkeypatch):
    # Every acknowledgement counts against the limit. Sync used to stop with an error,
    # so a flood from one person kept everybody else's messages from arriving.
    bob = make_device("bob-device")
    bundle = bob.state.identity.public_bundle()
    for name in ("flooder-1", "flooder-2"):
        sender = make_device(name)
        for _ in range(15):
            envelope = SessionState.initiate(sender.state.identity, bundle).encrypt(b"x")
            sender.http.post(
                "/v1/messages", headers=auth(sender.state.bearer_token), json=envelope.as_dict()
            )
    pauses: list[int] = []

    def wait(seconds: int) -> None:
        pauses.append(seconds)
        relay.app.state.limiter._windows.clear()  # the relay's window is over

    monkeypatch.setattr(api_client.time, "sleep", wait)
    assert len(bob.sync().delivered) == 30
    assert pauses and all(1 <= seconds <= 60 for seconds in pauses)


@pytest.mark.parametrize("retry_after", [None, "0x10", "-1", "121", "9" * 5000])
def test_an_unreasonable_pause_is_an_error_not_a_wait(monkeypatch, retry_after):
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    answer = httpx.Response(429, headers=headers, json={"detail": "slow down"})
    http = httpx.Client(transport=httpx.MockTransport(lambda _request: answer))
    monkeypatch.setattr(api_client.time, "sleep", lambda _s: pytest.fail("must not wait"))
    with pytest.raises(RelayUnavailable, match=r"\(429\): slow down"):
        RelayClient(RELAY_URL, "token", http=http).inbox()


def test_a_relay_that_never_stops_asking_for_pauses_is_given_up_on(monkeypatch):
    answer = httpx.Response(429, headers={"Retry-After": "1"}, json={"detail": "slow down"})
    http = httpx.Client(transport=httpx.MockTransport(lambda _request: answer))
    pauses: list[int] = []
    monkeypatch.setattr(api_client.time, "sleep", pauses.append)
    with pytest.raises(RelayUnavailable, match="429"):
        RelayClient(RELAY_URL, "token", http=http).inbox()
    assert pauses == [1] * api_client.MAX_PAUSES


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        # Caddy, asked for a host it does not serve
        (200, b"", "does not look like a secure-chat relay"),
        (200, b"[1]", "does not look like a secure-chat relay"),
        (302, b"<html>", r"does not look like a secure-chat relay.*\(302\): <html>"),
        (
            403,
            b'{"detail":"not here"}',
            r"does not look like a secure-chat relay.*\(403\): not here",
        ),
        (401, b'{"detail":"invalid bearer token"}', "no longer accepts this device"),
        (502, b"<h1>\x1b[2Jbad gateway</h1>", r"\(502\): <h1>\\x1b\[2Jbad gateway"),
        (502, b"", r"\(502\): no explanation"),  # Caddy, while the relay is down
    ],
)
def test_other_answers_are_explained_and_safe_to_print(status, body, error):
    answer = httpx.Response(status, content=body)
    http = httpx.Client(transport=httpx.MockTransport(lambda _request: answer))
    with pytest.raises(RuntimeError, match=error):
        RelayClient(RELAY_URL, "token", http=http).inbox()


def test_a_lost_registration_reply_is_explained(tmp_path, relay, fast_kdf):
    store = StateFile(tmp_path / "carol.json", PASSPHRASE, kdf=fast_kdf)
    state = store.create("carol-laptop")

    class LostReply(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            body = {"content-type": "application/json"}
            relay.http.post(request.url.path, content=request.read(), headers=body)
            raise httpx.ReadTimeout("", request=request)

    with pytest.raises(RelayUnavailable, match="ReadTimeout"):
        cli.register(state, store, RELAY_URL, http=httpx.Client(transport=LostReply()))
    # The name is used up: handing out a second token would let anyone who has an invite
    # and Carol's public keys take over her device.
    with pytest.raises(RuntimeError, match="create a device with another name"):
        cli.register(state, store, RELAY_URL, http=relay.http)
