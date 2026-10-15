"""The local state file is encrypted at rest (v1 gap: private keys were plaintext JSON)."""

from __future__ import annotations

import base64
import json

import pytest

from secure_chat_foundation.client import cli
from secure_chat_foundation.client.store import LocalState
from secure_chat_foundation.crypto.identity import IdentityKeyPair

PASSPHRASE = "correct horse battery staple"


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
    from secure_chat_foundation.client.store import StateFile

    return StateFile(tmp_path / "device.json", passphrase, kdf=kdf)


def test_round_trip_and_wrong_passphrase(tmp_path, fast_kdf):
    from secure_chat_foundation.client.store import StateFile, StateLocked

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
    from secure_chat_foundation.client.store import StateLocked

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
    from secure_chat_foundation.client.store import StateFormatError

    store = _new_store(tmp_path, fast_kdf)
    store.create("alice-device")
    document = json.loads(store.path.read_text())
    document["kdf"]["memory_cost_kib"] = 2**30  # would exhaust memory
    store.path.write_text(json.dumps(document))

    with pytest.raises(StateFormatError, match="memory_cost_kib"):
        _new_store(tmp_path, fast_kdf).load()


def test_plaintext_v1_state_is_refused_then_migrated(tmp_path, fast_kdf):
    from secure_chat_foundation.client.store import StateFormatError, migrate_plaintext_state

    path = tmp_path / "device.json"
    legacy = LocalState(identity=IdentityKeyPair.generate("alice-device"), bearer_token="tok")
    path.write_text(json.dumps(legacy.to_dict()))

    with pytest.raises(StateFormatError, match="migrate-state"):
        _new_store(tmp_path, fast_kdf).load()

    migrate_plaintext_state(path, PASSPHRASE, kdf=fast_kdf)
    assert _new_store(tmp_path, fast_kdf).load().to_dict() == legacy.to_dict()
    raw = path.read_text()
    assert all(secret not in raw for secret in _secrets_in(legacy))


def test_passphrase_policy_and_strong_default_kdf(tmp_path):
    from secure_chat_foundation.client.store import DEFAULT_KDF, StateFile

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
        ["migrate-state"],
        ["register", "--server", "https://relay.example.org"],
        ["fingerprint", "bob-device"],
        ["send", "bob-device", "hello"],
        ["sync"],
        ["quarantine"],
        ["revoke", "--yes"],
        ["status"],
    ],
)
def test_every_command_has_a_handler(argv):
    assert callable(cli.build_parser().parse_args(argv).run)
