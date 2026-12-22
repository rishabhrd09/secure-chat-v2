"""The local state file is encrypted at rest (v1 gap: private keys were plaintext JSON)."""

from __future__ import annotations

import base64
import json
import os

import pytest

from secure_chat_foundation.client import cli
from secure_chat_foundation.client import store as store_module
from secure_chat_foundation.client.store import (
    DEFAULT_KDF,
    LocalState,
    StateBusy,
    StateFile,
    StateFormatError,
    StateLocked,
)
from secure_chat_foundation.crypto.identity import IdentityKeyPair

from relay_helpers import PASSPHRASE


def _secrets_in(state: LocalState) -> list[str]:
    identity = state.identity.to_dict()
    secrets = [identity["agreement_private_key_b64"], identity["signing_private_key_b64"]]
    if state.bearer_token:
        secrets.append(state.bearer_token)
    for session in state.sessions.values():
        body = session.to_dict()
        secrets.append(body["sending_chain"]["chain_key_b64"])
        secrets.append(body["receiving_chain"]["chain_key_b64"])
    return secrets


def test_state_file_reveals_no_secret_at_rest(make_device):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "hello")
    bob.sync()

    for device in (alice, bob):
        raw = device.path.read_text(encoding="utf-8")
        for secret in _secrets_in(device.reload()):
            assert secret not in raw
        assert "hello" not in raw


def _new_store(tmp_path, kdf, passphrase: str = PASSPHRASE):
    return StateFile(tmp_path / "device.json", passphrase, kdf=kdf)


def test_round_trip_and_wrong_passphrase(tmp_path, fast_kdf):
    store = _new_store(tmp_path, fast_kdf)
    created = store.create("alice-device")
    created.bearer_token = "token-value"
    store.save(created)

    loaded = _new_store(tmp_path, fast_kdf).load()
    assert loaded.to_dict() == created.to_dict()
    with pytest.raises(StateLocked):
        StateFile(store.path, "not the right passphrase").load()


@pytest.mark.parametrize("field", ["device_id", "ciphertext_b64", "kdf"])
def test_tampering_with_any_part_of_the_file_is_detected(tmp_path, fast_kdf, field):
    store = _new_store(tmp_path, fast_kdf)
    store.create("alice-device")
    document = json.loads(store.path.read_text())
    if field == "device_id":
        document["device_id"] = "mallory-device"
    elif field == "ciphertext_b64":
        blob = bytearray(base64.b64decode(document["ciphertext_b64"]))
        blob[0] ^= 0x01
        document["ciphertext_b64"] = base64.b64encode(bytes(blob)).decode()
    else:
        document["kdf"]["time_cost"] = 2  # a downgrade attempt still breaks the AEAD
    store.path.write_text(json.dumps(document))

    with pytest.raises(StateLocked):
        _new_store(tmp_path, fast_kdf).load()


def test_unreasonable_kdf_parameters_are_refused_before_deriving(tmp_path, fast_kdf):
    store = _new_store(tmp_path, fast_kdf)
    store.create("alice-device")
    document = json.loads(store.path.read_text())
    document["kdf"]["memory_cost_kib"] = 2**30  # would exhaust memory
    store.path.write_text(json.dumps(document))

    with pytest.raises(StateFormatError, match="memory_cost_kib"):
        _new_store(tmp_path, fast_kdf).load()


def _set(field: str, value: object):
    def damage(document: dict[str, object]) -> None:
        document[field] = value

    return damage


def _set_kdf(field: str, value: object):
    def damage(document: dict[str, object]) -> None:
        document["kdf"][field] = value

    return damage


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        (_set("format", "something-else"), "not a secure-chat state file"),
        (_set("version", 1), "unsupported state file version"),
        (_set("cipher", "AES-128-ECB"), "unsupported state cipher"),
        (_set("device_id", None), "lacks a device_id"),
        (_set("kdf", None), "unsupported key-derivation function"),
        (_set_kdf("name", "md5"), "unsupported key-derivation function"),
        (_set_kdf("time_cost", 0), "time_cost must be an integer"),
        (_set_kdf("parallelism", True), "parallelism must be an integer"),
        (_set("salt_b64", 7), "salt_b64 is missing"),
        (_set("salt_b64", "AAAA"), "salt_b64 is invalid"),
        (_set("nonce_b64", "not base64!"), "nonce_b64 is invalid"),
        (_set("ciphertext_b64", None), "ciphertext_b64 is missing"),
    ],
)
def test_a_damaged_file_is_refused_with_its_reason(tmp_path, fast_kdf, damage, message):
    store = _new_store(tmp_path, fast_kdf)
    store.create("alice-device")
    document = json.loads(store.path.read_text())
    damage(document)
    store.path.write_text(json.dumps(document))
    with pytest.raises(StateFormatError, match=message):
        _new_store(tmp_path, fast_kdf).load()


@pytest.mark.parametrize(
    ("content", "message"), [("not json", "not valid JSON"), ("[]", "must be a JSON object")]
)
def test_a_file_that_is_not_a_state_file_is_refused(tmp_path, fast_kdf, content, message):
    store = _new_store(tmp_path, fast_kdf)
    store.path.write_text(content)
    with pytest.raises(StateFormatError, match=message):
        store.load()


def test_a_plaintext_state_is_refused(tmp_path, fast_kdf):
    # v1 kept private keys in plain JSON; nothing may load, or write, such a file again.
    plaintext = LocalState(identity=IdentityKeyPair.generate("alice-device"), bearer_token="tok")
    store = _new_store(tmp_path, fast_kdf)
    store.path.write_text(json.dumps(plaintext.to_dict()))
    with pytest.raises(StateFormatError, match="not a secure-chat state file"):
        store.load()
    with pytest.raises(RuntimeError, match="before saving"):
        store.save(plaintext)


def test_a_header_that_names_another_device_is_refused(tmp_path, fast_kdf, monkeypatch):
    # The header is authenticated, so this takes the passphrase; it is still checked.
    store = _new_store(tmp_path, fast_kdf)
    state = store.create("alice-device")
    other = LocalState(identity=IdentityKeyPair.generate("mallory-device")).to_dict()
    monkeypatch.setattr(LocalState, "to_dict", lambda _self: other)
    store.save(state)
    with pytest.raises(StateFormatError, match="does not match its contents"):
        _new_store(tmp_path, fast_kdf).load()


def test_a_failed_save_leaves_the_old_state_and_no_temporary_file(tmp_path, fast_kdf, monkeypatch):
    store = _new_store(tmp_path, fast_kdf)
    state = store.create("alice-device")
    before = store.path.read_bytes()

    def disk_full(_descriptor):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store_module.os, "fsync", disk_full)
    with pytest.raises(OSError, match="No space left"):
        store.save(state)
    assert store.path.read_bytes() == before
    assert sorted(path.name for path in tmp_path.iterdir()) == ["device.json", "device.json.lock"]


def test_the_state_file_needs_no_posix_only_calls(tmp_path, fast_kdf, monkeypatch):
    # Windows has os.fchmod only since Python 3.13, so creating a device failed there.
    monkeypatch.delattr(os, "fchmod", raising=False)
    store = _new_store(tmp_path, fast_kdf)
    old_umask = os.umask(0)
    try:
        store.create("alice-device")
    finally:
        os.umask(old_umask)
    # Private even with the most permissive umask, and so is the lock file: whoever can
    # open that one can hold it, and stop every command.
    if os.name == "posix":
        modes = {path.name: oct(path.stat().st_mode & 0o777) for path in tmp_path.iterdir()}
        assert modes == {"device.json": "0o600", "device.json.lock": "0o600"}


def test_the_same_passphrase_opens_the_file_from_any_keyboard(tmp_path, fast_kdf):
    # One keyboard sends "é" as one code point, another as "e" and a combining accent.
    composed, decomposed = "caf\u00e9 batterie agrafe", "cafe\u0301 batterie agrafe"
    assert composed != decomposed
    _new_store(tmp_path, fast_kdf, composed).create("alice-device")
    assert _new_store(tmp_path, fast_kdf, decomposed).load().identity.device_id == "alice-device"


def test_debug_output_of_the_state_shows_no_secret(make_device):
    alice, bob = make_device("alice-device"), make_device("bob-device")
    alice.send(bob, "hello")
    bob.sync()
    for device in (alice, bob):
        shown = repr(device.state)
        assert device.device_id in shown
        assert device.state.bearer_token not in shown
        for session in device.state.sessions.values():
            for chain in (session.sending_chain, session.receiving_chain):
                assert repr(chain.chain_key) not in shown


def test_a_second_command_waits_and_then_says_why_it_stops(tmp_path, fast_kdf, monkeypatch):
    first = _new_store(tmp_path, fast_kdf)
    first.create("alice-device")
    monkeypatch.setattr(store_module, "LOCK_TIMEOUT_SECONDS", 0.2)
    with first.opened():
        with pytest.raises(StateBusy, match="another command is using"):
            with _new_store(tmp_path, fast_kdf).opened():
                pass
    with _new_store(tmp_path, fast_kdf).opened() as state:  # free again
        assert state.identity.device_id == "alice-device"


def test_creating_a_device_never_replaces_an_existing_one(tmp_path, fast_kdf):
    store = _new_store(tmp_path, fast_kdf)
    store.create("alice-device")
    with pytest.raises(FileExistsError):
        _new_store(tmp_path, fast_kdf).create("bob-device")
    assert store.load().identity.device_id == "alice-device"


def test_a_missing_file_is_explained_and_leaves_nothing_behind(tmp_path, fast_kdf):
    store = _new_store(tmp_path, fast_kdf)
    for use in (store.load, lambda: store.opened().__enter__()):
        with pytest.raises(FileNotFoundError, match="run the init command first"):
            use()
    assert list(tmp_path.iterdir()) == []


def test_passphrase_policy_and_strong_default_kdf(tmp_path):
    with pytest.raises(ValueError, match="at least"):
        StateFile(tmp_path / "short.json", "too short").create("alice-device")

    # RFC 9106's second recommended option: Argon2id, t=3, 64 MiB, p=4.
    assert (DEFAULT_KDF.time_cost, DEFAULT_KDF.memory_cost_kib, DEFAULT_KDF.parallelism) == (
        3,
        65536,
        4,
    )
    store = StateFile(tmp_path / "default.json", PASSPHRASE)
    store.create("alice-device")
    header = json.loads(store.path.read_text())
    assert header["kdf"] == {
        "name": "argon2id",
        "time_cost": 3,
        "memory_cost_kib": 65536,
        "parallelism": 4,
    }
    assert header["cipher"] == "AES-256-GCM"
    assert oct(store.path.stat().st_mode & 0o777) == "0o600"


def test_cli_takes_the_passphrase_from_the_environment(tmp_path, monkeypatch, capsys):
    path = tmp_path / "cli.json"
    monkeypatch.setenv("SECURE_CHAT_PASSPHRASE", PASSPHRASE)
    cli.main(["--state", str(path), "init", "alice-device"])
    cli.main(["--state", str(path), "status"])
    out = capsys.readouterr().out
    assert "device: alice-device" in out
    assert "agreement_private_key_b64" not in path.read_text()


@pytest.mark.parametrize(
    "argv",
    [
        ["init", "alice-device"],
        ["register", "--server", "https://relay.example.org"],
        ["fingerprint", "bob-device"],
        ["send", "bob-device", "hello"],
        ["send", "bob-device", "--new-session"],
        ["sync"],
        ["listen"],
        ["quarantine"],
        ["revoke", "--yes"],
        ["status"],
    ],
)
def test_every_command_has_a_handler(argv):
    assert callable(cli.build_parser().parse_args(argv).run)
