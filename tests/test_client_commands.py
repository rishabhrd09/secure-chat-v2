"""``secure-chat-client`` as a user runs it: one command after another, through ``main``."""

from __future__ import annotations

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from secure_chat_foundation.client import cli
from secure_chat_foundation.client.store import StateFile

from relay_helpers import INVITE, PASSPHRASE, RELAY_URL


def _fails(capsys, run, *arguments) -> str:
    """Run a command that must fail, and return the error it shows."""
    with pytest.raises(SystemExit) as failed:
        run(*arguments)
    assert failed.value.code == 1
    error = capsys.readouterr().err
    assert error.startswith("error: ") and "Traceback" not in error
    return error


def test_two_people_from_init_to_revoke(tmp_path, relay, command, make_device, capsys):
    # `make_device` creates and registers; here the commands do it, for one new device.
    alice = make_device("alice-device")
    bob = make_device("bob-device")
    capsys.readouterr()

    command(alice, "fingerprint", "bob-device")
    command(bob, "fingerprint", "alice-device")
    numbers = [line for line in capsys.readouterr().out.splitlines() if line[:5].isdigit()]
    assert len(numbers) == 2 and numbers[0] == numbers[1]

    command(alice, "send", "bob-device", "hello")
    command(bob, "sync")
    assert "<alice-device> hello" in capsys.readouterr().out
    command(bob, "sync")
    assert "inbox is empty" in capsys.readouterr().out

    command(bob, "status")
    status = capsys.readouterr().out
    assert "pinned peers: alice-device" in status and "sessions: 1" in status
    command(bob, "quarantine")
    assert "no quarantined messages" in capsys.readouterr().out

    assert "Rerun with --yes" in _fails(capsys, command, bob, "revoke")
    command(bob, "revoke", "--reason", "compromised", "--yes")
    assert "revoked bob-device" in capsys.readouterr().out
    assert "create a new device" in _fails(capsys, command, bob, "sync")
    command(bob, "status")
    assert "this device was revoked at" in capsys.readouterr().out

    # Alice learns it when she writes, and her state remembers it.
    assert "bob-device has been revoked" in _fails(
        capsys, command, alice, "send", "bob-device", "still there?"
    )
    command(alice, "status")
    assert "revoked peers: bob-device" in capsys.readouterr().out


def test_a_message_to_a_device_that_was_just_revoked_is_dropped(make_device, command, capsys):
    alice, bob, carol = (make_device(f"{name}-device") for name in ("alice", "bob", "carol"))
    alice.send(bob, "hello")
    alice.send(carol, "hello")
    alice.state.outbox.append(
        alice.state.sessions[alice.state.active_session_by_peer["bob-device"]].encrypt(b"waiting")
    )
    alice.store.save(alice.state)
    command(bob, "revoke", "--yes")
    command(alice, "sync")
    assert "dropped a queued message to revoked device bob-device" in capsys.readouterr().out
    assert alice.reload().outbox == []
    # Carol's session stays.
    assert [session.peer_device_id for session in alice.state.sessions.values()] == ["carol-device"]


def test_the_quarantine_list_cannot_control_the_terminal(make_device, command, capsys):
    bob = make_device("bob-device")
    bob.state.add_quarantine(
        cli.QuarantineRecord(7, "x\x1b[2J", None, None, "malformed", "ab" * 32, "2026-01-01")
    )
    bob.state.add_quarantine(
        cli.QuarantineRecord(8, None, None, None, "malformed", "cd" * 32, "2026-01-01")
    )
    bob.store.save(bob.state)
    command(bob, "quarantine")
    shown = capsys.readouterr().out
    assert "from=x\\x1b[2J " in shown and "from=? " in shown and "\x1b" not in shown


def test_the_message_can_be_typed_instead_of_passed(make_device, command, monkeypatch, capsys):
    # An argument is visible in the process list and stays in the shell's history.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    monkeypatch.setattr("builtins.input", lambda _prompt: "typed")
    command(alice, "send", "bob-device")
    assert [text for _sender, text in bob.sync().delivered] == ["typed"]

    monkeypatch.setattr("builtins.input", lambda _prompt: "")
    assert "the message is empty" in _fails(capsys, command, alice, "send", "bob-device")

    def no_terminal(_prompt):
        raise EOFError("EOF when reading a line")

    monkeypatch.setattr("builtins.input", no_terminal)
    assert "EOF" in _fails(capsys, command, alice, "send", "bob-device")


def test_a_passphrase_typed_out_of_habit_is_not_sent(make_device, command, monkeypatch, capsys):
    # Every command asks for the passphrase first. If `send` asked for the message first,
    # people would type their passphrase there, and send it to the other person.
    alice, _bob = make_device("alice-device"), make_device("bob-device")
    monkeypatch.delenv(cli.PASSPHRASE_ENV)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    prompts: list[str] = []
    passphrases = iter([PASSPHRASE, "wrong"])

    def passphrase(prompt: str) -> str:
        prompts.append(prompt)
        return next(passphrases)

    def message(prompt: str) -> str:
        prompts.append(prompt)
        # Meanwhile another command can use the state file.
        with StateFile(alice.path, PASSPHRASE).opened():
            return "typed"

    monkeypatch.setattr(cli.getpass, "getpass", passphrase)
    monkeypatch.setattr("builtins.input", message)
    command(alice, "send", "bob-device")
    assert prompts == ["State passphrase: ", "Message: "]
    # A wrong passphrase shows before a message is written for nothing.
    assert "wrong passphrase" in _fails(capsys, command, alice, "send", "bob-device")
    assert prompts == ["State passphrase: ", "Message: ", "State passphrase: "]


def test_nobody_types_a_passphrase_for_a_file_that_is_not_there(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "read_passphrase", lambda **_: pytest.fail("asked in vain"))
    for command in (["status"], ["send", "bob-device"], ["listen"]):
        error = _fails(capsys, cli.main, ["--state", str(tmp_path / "none.json"), *command])
        assert "state file not found" in error and "change to the folder" in error


def test_two_commands_at_once_do_not_undo_each_other(make_device, command, capsys):
    # `send` used to load the state while `sync` ran, then save its older copy over it.
    # The session that `sync` had just accepted was gone, and with it all that followed.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    make_device("carol-device")
    alice.send(bob, "first")
    store = StateFile(bob.path, PASSPHRASE)
    with ThreadPoolExecutor(max_workers=1) as other_terminal:
        with store.opened() as state:
            sending = other_terminal.submit(command, bob, "send", "carol-device", "hi")
            assert len(cli.sync_messages(state, store, http=bob.http).delivered) == 1
            assert not sending.done()
        sending.result(timeout=10)
    alice.send(bob, "second")
    capsys.readouterr()
    command(bob, "sync")
    assert "<alice-device> second" in capsys.readouterr().out
    assert len(bob.reload().sessions) == 2


def test_two_sends_at_once_both_arrive(make_device, command):
    # The second used to reuse a message number; the relay refused it and it was dropped.
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "zero")
    with ThreadPoolExecutor(max_workers=4) as terminals:
        texts = [f"message {index}" for index in range(4)]
        for sent in [terminals.submit(command, alice, "send", "bob-device", t) for t in texts]:
            sent.result(timeout=20)
    assert sorted(text for _sender, text in bob.sync().delivered) == [*texts, "zero"]


def test_an_interrupt_ends_a_command_quietly(make_device, command, monkeypatch):
    alice = make_device("alice-device")

    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "sync_messages", interrupted)
    with pytest.raises(SystemExit) as stopped:
        command(alice, "sync")
    assert stopped.value.code == 130


def test_listen_is_a_sync_that_stays(make_device, command, monkeypatch, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "waiting")

    def one_hint_then_ctrl_c(relay, sync):
        assert relay.bearer_token == bob.state.bearer_token
        sync()
        # The state is free in between: a `send` from another terminal gets through.
        command(bob, "send", "alice-device", "got it")
        alice.send(bob, "live")
        sync()
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "listen", one_hint_then_ctrl_c)
    command(bob, "listen")
    shown = capsys.readouterr().out
    assert "press Ctrl-C to stop" in shown
    assert "<alice-device> waiting" in shown and "<alice-device> live" in shown
    assert "inbox is empty" not in shown


@pytest.mark.parametrize("relay_settings", [{"inbox_page_bytes": 1}])  # one message a page
def test_a_very_long_inbox_takes_several_syncs(make_device, command, monkeypatch, capsys):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    for index in range(4):
        alice.send(bob, f"message {index}")
    monkeypatch.setattr(cli, "MAX_INBOX_PAGES", 2)
    capsys.readouterr()
    command(bob, "sync")
    shown = capsys.readouterr().out
    assert "message 1" in shown and "message 2" not in shown
    assert "more messages are waiting; run sync again" in shown
    # `listen` goes on by itself.
    monkeypatch.setattr(cli, "listen", lambda _relay, sync: sync())
    command(bob, "listen")
    assert "message 3" in capsys.readouterr().out


def test_the_client_needs_none_of_the_relays_packages():
    # An install without the "server" extra has only what the client imports.
    code = "import sys, secure_chat_foundation.client.cli; print(*sys.modules)"
    source = str(Path(cli.__file__).parents[2])
    ran = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONPATH": source},
        capture_output=True,
        text=True,
        check=True,
    )
    loaded = set(ran.stdout.split())
    assert {"argon2", "cryptography", "httpx", "websockets"} <= loaded
    assert not loaded & {"alembic", "fastapi", "psycopg", "pydantic", "sqlalchemy", "uvicorn"}


# --- registration and passphrases ---------------------------------------------------------


@pytest.fixture
def at_a_terminal(monkeypatch):
    """Answer the prompts of a command, in order."""

    def _answer(*answers: str) -> None:
        replies = iter(answers)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
        monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: next(replies))

    return _answer


@pytest.mark.parametrize("relay_settings", [{"invite_token": INVITE}])
def test_register_asks_for_the_invite_when_the_relay_needs_one(
    tmp_path, relay, command, fast_kdf, at_a_terminal, monkeypatch, capsys
):
    path = tmp_path / "carol.json"
    StateFile(path, PASSPHRASE, kdf=fast_kdf).create("carol-laptop")
    register = ["--state", str(path), "register", "--server", f"{RELAY_URL}/"]

    # Without a terminal there is nobody to ask, and a wrong one is not asked for again.
    assert "requires a valid invite" in _fails(capsys, cli.main, register)
    monkeypatch.setenv(cli.INVITE_TOKEN_ENV, "wrong")
    at_a_terminal()
    assert "requires a valid invite" in _fails(capsys, cli.main, register)

    monkeypatch.delenv(cli.INVITE_TOKEN_ENV)
    at_a_terminal(INVITE)
    cli.main(register)
    assert f"registered 'carol-laptop' at {RELAY_URL}\n" in capsys.readouterr().out
    assert "already registered" in _fails(capsys, cli.main, register)


def test_the_passphrase_is_asked_for_twice_when_it_is_new(tmp_path, at_a_terminal, monkeypatch):
    monkeypatch.delenv(cli.PASSPHRASE_ENV, raising=False)
    at_a_terminal(PASSPHRASE, "a typing mistake")
    with pytest.raises(ValueError, match="do not match"):
        cli.read_passphrase(confirm=True)
    at_a_terminal(PASSPHRASE)
    assert cli.read_passphrase(confirm=False) == PASSPHRASE


def test_without_a_terminal_a_missing_passphrase_is_explained(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(cli.PASSPHRASE_ENV, raising=False)
    error = _fails(capsys, cli.main, ["--state", str(tmp_path / "a.json"), "init", "carol-laptop"])
    assert cli.PASSPHRASE_ENV in error


def test_a_device_with_an_old_style_name_cannot_register(
    tmp_path, relay, command, fast_kdf, capsys
):
    # Made by an earlier version, which still accepted upper-case letters.
    path = tmp_path / "carol.json"
    StateFile(path, PASSPHRASE, kdf=fast_kdf).create("Carol-Laptop")
    register = ["--state", str(path), "register", "--server", RELAY_URL]
    assert "(422)" in _fails(capsys, cli.main, register)


def test_an_unregistered_device_is_told_what_to_do(tmp_path, command, fast_kdf, capsys):
    path = tmp_path / "carol.json"
    StateFile(path, PASSPHRASE, kdf=fast_kdf).create("carol-laptop")
    assert "run register first" in _fails(capsys, cli.main, ["--state", str(path), "sync"])


@pytest.mark.parametrize("server", ["http://relay.example.org", "https://é..org", "relay"])
def test_an_unusable_server_address_is_explained(tmp_path, fast_kdf, monkeypatch, capsys, server):
    path = tmp_path / "carol.json"
    StateFile(path, PASSPHRASE, kdf=fast_kdf).create("carol-laptop")
    monkeypatch.setenv(cli.PASSPHRASE_ENV, PASSPHRASE)
    _fails(capsys, cli.main, ["--state", str(path), "register", "--server", server])
    assert StateFile(path, PASSPHRASE).load().bearer_token is None
