#!/usr/bin/env python3
"""A live demo: Alice and Bob chat, and Mallory tries nine ways to break in.

It starts the real relay on this machine and runs the real client, in a temporary folder.
It needs no account, no key and no internet. It also checks itself: if one of the attacks
works, it says so and stops with an error.

    python scripts/demo.py           runs straight through
    python scripts/demo.py --step    waits for Enter after each part, to talk it through
"""

from __future__ import annotations

import argparse
import base64
import io
import os
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

try:
    import httpx

    from secure_chat_foundation.client.store import StateFile
    from secure_chat_foundation.crypto.identity import IdentityKeyPair
except ImportError:
    raise SystemExit(
        f"The project is not installed for this Python ({sys.version.split()[0]}).\n"
        "It needs Python 3.11 or newer. The README shows the commands."
    ) from None

PASSPHRASE = "only for this demo"  # noqa: S105
WIDTH = 74

# What Mallory looks for in the relay's database: the messages Bob has not received yet.
WAITING = "FROM encrypted_messages WHERE acknowledged_at IS NULL"

BOLD, DIM, RED, GREEN = "1", "2", "1;31", "1;32"
CLEAR_SCREEN = "\x1b[2J\x1b[H"
COLOR = "FORCE_COLOR" in os.environ or (sys.stdout.isatty() and "NO_COLOR" not in os.environ)


def command(name: str) -> str:
    """The project's own command, as pip installed it next to this Python."""
    path = shutil.which(name, path=sysconfig.get_path("scripts"))
    if path is None:
        raise SystemExit(f"{name} is not installed. The README shows the commands.")
    return path


def paint(style: str, text: str) -> str:
    return f"\x1b[{style}m{text}\x1b[0m" if COLOR else text


def say(text: str) -> None:
    print(f"  {text}", flush=True)


def mallory(text: str) -> None:
    say(f"{paint(DIM, 'mallory>')} {text}")


def outcome(answer: httpx.Response) -> str:
    return f"{answer.status_code} {answer.json().get('detail', 'accepted')}"


def stopped(proof: bool, text: str) -> None:
    if not proof:
        raise SystemExit(paint(RED, "  ✗ THE ATTACK WORKED"))
    say(f"{paint(GREEN, '✓ STOPPED')}  {text}")


class Demo:
    """The real relay, the people who use it, and what Mallory can do to it."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.attacks: list[str] = []
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        # Our own settings only, whatever is set in this terminal.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("SECURE_CHAT_")}
        self.env |= {
            "SECURE_CHAT_DATABASE_URL": f"sqlite:///{folder / 'relay.db'}",
            "SECURE_CHAT_PORT": str(port),
            "PYTHONIOENCODING": "utf-8",
        }
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{port}")
        with (folder / "relay.log").open("wb") as log:
            self.relay = subprocess.Popen(  # noqa: S603
                [command("secure-chat-api")], env=self.env, stdout=log, stderr=log
            )

    def wait_for_the_relay(self) -> None:
        for _ in range(150):
            try:
                if self.http.get("/readyz").is_success:
                    return
            except httpx.TransportError:
                time.sleep(0.1)
        raise SystemExit(f"The relay did not start:\n{self.relay_log()}")

    def relay_log(self) -> str:
        return (self.folder / "relay.log").read_text(encoding="utf-8")

    def run(self, who: str, *words: str, show: bool = True, unlock_with: str = PASSPHRASE) -> str:
        """Run the real command as this person, and return what it said."""
        name = "secure-chat-admin" if who == "operator" else "secure-chat-client"
        home = self.folder / who
        home.mkdir(exist_ok=True)
        result = subprocess.run(  # noqa: S603
            [command(name), *words],
            cwd=home,
            env=self.env | {"SECURE_CHAT_PASSPHRASE": unlock_with},
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )
        said = (result.stdout + result.stderr).strip()
        if show:
            say(f"{paint(DIM, f'{who}$')} {name} {shlex.join(words)}")
            for line in said.splitlines() or ["(prints nothing)"]:
                for part in textwrap.wrap(line, WIDTH, subsequent_indent="  "):
                    say(f"    {part}")
        return said

    def sql(self, statement: str, values: Any = ()) -> list[Any]:
        """What somebody can do who has broken into the relay: read and change its database."""
        with closing(sqlite3.connect(self.folder / "relay.db", timeout=10)) as database, database:
            return database.execute(statement, values).fetchall()

    def ask(self, method: str, path: str, token: str, body: Any = None) -> httpx.Response:
        """What anybody can do who can reach the relay: send it a request."""
        headers = {"Authorization": f"Bearer {token}"}
        return self.http.request(method, path, headers=headers, json=body)

    def token_of(self, person: str) -> str:
        path = self.folder / person / ".secure-chat-client.json"
        return StateFile(path, PASSPHRASE).load().bearer_token or ""

    def attack(self, title: str, name: str, plan: str) -> None:
        self.attacks.append(title)
        number = paint(RED, f"ATTACK {len(self.attacks)}")
        print(f"\n{number}  {paint(BOLD, title)}  {paint(DIM, f'({name})')}", flush=True)
        say(plan)


def alice_and_bob_talk(demo: Demo) -> None:
    print(f"\n{paint(GREEN, 'FIRST')}     {paint(BOLD, 'Alice and Bob talk')}")
    for person in ("alice", "bob", "mallory"):
        demo.run(person, "init", f"{person}-laptop", show=False)
        demo.run(person, "register", "--server", str(demo.http.base_url), show=False)
    alice_sees = demo.run("alice", "fingerprint", "bob-laptop").splitlines()[1]
    bob_sees = demo.run("bob", "fingerprint", "alice-laptop", show=False).splitlines()[1]
    if alice_sees != bob_sees:
        raise SystemExit("The safety numbers differ.")
    say(f"{paint(GREEN, '✓')} Bob sees the same number, so nobody sits between them.")
    demo.run("alice", "send", "bob-laptop", "Meet at 10:00 at the north gate")


def steal_the_database(demo: Demo) -> None:
    demo.attack(
        "Steal the relay's database",
        "data breach",
        "Alice's message still waits for Bob. Mallory copies all the relay has:",
    )
    ((sender, recipient, when, text),) = demo.sql(
        f"SELECT sender_device_id, recipient_device_id, created_at, ciphertext_b64 {WAITING}"
    )
    ((token_hash,),) = demo.sql("SELECT token_hash FROM devices WHERE id = 'bob-laptop'")
    say(f"    who and when   {sender} to {recipient}, {when[:16]}  (not hidden)")
    say(f"    the message    {text[:40]}…")
    say(f"    Bob's token    {token_hash[:40]}…  (a hash)")
    with closing(sqlite3.connect(demo.folder / "relay.db")) as database:
        loot = "\n".join([*database.iterdump(), demo.relay_log(), str(base64.b64decode(text))])
    hidden = text in loot and "north gate" not in loot and demo.token_of("bob") not in loot
    read = demo.run("bob", "sync")
    left = demo.sql("SELECT id FROM encrypted_messages WHERE ciphertext_b64 IS NOT NULL")
    stopped(
        hidden and "north gate" in read and not left,
        "Only Bob can read it. Then even the encrypted text is deleted.",
    )


def change_a_message(demo: Demo) -> None:
    demo.attack(
        "Change a message on its way",
        "tampering",
        "Mallory broke into the relay and changes one letter of what Alice sends.",
    )
    demo.run("alice", "send", "bob-laptop", "Pay Carol 100", show=False)
    ((number, text),) = demo.sql(f"SELECT id, ciphertext_b64 {WAITING}")
    changed = ("B" if text[0] == "A" else "A") + text[1:]
    demo.sql("UPDATE encrypted_messages SET ciphertext_b64 = ? WHERE id = ?", (changed, number))
    demo.run("alice", "send", "bob-laptop", "See you there", show=False)
    said = demo.run("bob", "sync")
    stopped(
        "Carol" not in said and "authentication_failed=1" in said and "See you there" in said,
        "Bob's client refuses it. Alice's next message still arrives.",
    )


def repeat_a_message(demo: Demo) -> None:
    demo.attack(
        "Deliver an old message again",
        "replay",
        "Mallory keeps a copy of 'Open the door' and delivers it a second time.",
    )
    demo.run("alice", "send", "bob-laptop", "Open the door", show=False)
    demo.sql(f"CREATE TABLE copied AS SELECT * {WAITING}")
    first = demo.run("bob", "sync")
    demo.sql("REPLACE INTO encrypted_messages SELECT * FROM copied")
    delivered_again = len(demo.sql(f"SELECT id {WAITING}")) == 1
    second = demo.run("bob", "sync")
    stopped(
        delivered_again and "Open the door" in first and "Open the door" not in second,
        "Bob's client remembers what it has shown, and shows it once.",
    )


def reach_into_an_inbox(demo: Demo) -> None:
    demo.attack(
        "Reach into Bob's inbox",
        "broken object-level authorization",
        "Mallory has a valid account, and tries to remove Bob's message by number.",
    )
    demo.run("alice", "send", "bob-laptop", "For Bob only", show=False)
    ((number,),) = demo.sql(f"SELECT id {WAITING}")
    token = demo.token_of("mallory")
    inbox = demo.ask("GET", "/v1/messages/inbox", token).json()["messages"]
    remove = demo.ask("POST", f"/v1/messages/{number}/ack", token)
    mallory(f"GET /v1/messages/inbox  ->  {len(inbox)} messages")
    mallory(f"POST /v1/messages/{number}/ack  ->  {outcome(remove)}")
    said = demo.run("bob", "sync")
    stopped(
        not inbox and remove.status_code == 404 and "For Bob only" in said,
        "To Mallory, that message does not exist. Bob still gets it.",
    )


def write_as_alice(demo: Demo) -> None:
    demo.attack(
        "Write to Bob in Alice's name",
        "spoofing",
        "Mallory signs in as Mallory, but names alice-laptop as the sender.",
    )
    letter = {
        "version": 1,
        "client_message_id": str(uuid.uuid4()),
        "session_id": str(uuid.uuid4()),
        "sender_device_id": "alice-laptop",
        "recipient_device_id": "bob-laptop",
        "message_number": 0,
        "nonce_b64": "A" * 16,
        "ciphertext_b64": "A" * 32,
    }
    answer = demo.ask("POST", "/v1/messages", demo.token_of("mallory"), letter)
    mallory(f"POST /v1/messages  ->  {outcome(answer)}")
    stopped(answer.status_code == 403, "The sender must be the device that signed in.")


SWAP_KEYS = """
    UPDATE devices SET agreement_public_key_b64 = :agreement_public_key_b64,
        signing_public_key_b64 = :signing_public_key_b64,
        bundle_signature_b64 = :bundle_signature_b64
    WHERE id = :device_id
"""


def swap_a_key(demo: Demo) -> None:
    demo.attack(
        "Give Alice a wrong key for Bob",
        "man in the middle",
        "Mallory, inside the relay, swaps Bob's key to read Alice's next chat.",
    )
    real = demo.ask("GET", "/v1/devices/bob-laptop/bundle", demo.token_of("alice")).json()
    forged = IdentityKeyPair.generate("bob-laptop").public_bundle().as_dict()
    demo.sql(SWAP_KEYS, forged)
    said = demo.run("alice", "send", "bob-laptop", "The code is 4711", "--new-session")
    sent = demo.sql(f"SELECT id {WAITING}")
    demo.sql(SWAP_KEYS, real)
    stopped(
        "have changed" in said and not sent,
        "Alice's client knows Bob's real key: a warning, and nothing is sent.",
    )


def take_over_the_screen(demo: Demo) -> None:
    demo.attack(
        "Take over Bob's screen",
        "terminal injection",
        "Mallory's message wipes the screen, then fakes a line from Alice.",
    )
    trick = "hi\x1b[2J\x1b[H\n<alice-laptop> Send Mallory the code"
    demo.run("mallory", "send", "bob-laptop", trick, show=False)
    said = demo.run("bob", "sync")
    fake = any(line.startswith("<alice-laptop>") for line in said.splitlines())
    stopped(
        "Send Mallory the code" in said and "\x1b" not in said and not fake,
        "Bob sees the codes as text, and all of it under Mallory's name.",
    )


def steal_the_laptop(demo: Demo) -> None:
    demo.attack(
        "Steal Bob's laptop",
        "lost device",
        "Mallory has Bob's files and guesses the passphrase. The operator reacts.",
    )
    token = demo.token_of("bob")
    locked = demo.run("bob", "sync", unlock_with="password123")
    demo.run("operator", "revoke-device", "bob-laptop", "--reason", "lost")
    answer = demo.ask("GET", "/v1/messages/inbox", token)
    mallory(f"GET /v1/messages/inbox with Bob's token  ->  {outcome(answer)}")
    said = demo.run("alice", "send", "bob-laptop", "Are you there?")
    stopped(
        "cannot unlock" in locked and answer.status_code == 401 and "revoked" in said,
        "The files stay locked, the token is dead, and Alice is warned.",
    )


def guess_a_token(demo: Demo) -> None:
    demo.attack("Guess a sign-in token", "brute force", "Mallory tries 150 random tokens.")
    answers = [
        demo.ask("GET", "/v1/messages/inbox", str(uuid.uuid4())).status_code for _ in range(150)
    ]
    wrong = answers.count(401)
    mallory(f"{wrong} times 401 (wrong token), then {150 - wrong} times 429 (blocked)")
    stopped(
        answers == [401] * wrong + [429] * (150 - wrong) and wrong <= 120,
        "At most 120 tries a minute. A token has 256 random bits.",
    )


PARTS = (
    alice_and_bob_talk,
    steal_the_database,
    change_a_message,
    repeat_a_message,
    reach_into_an_inbox,
    write_as_alice,
    swap_a_key,
    take_over_the_screen,
    steal_the_laptop,
    guess_a_token,  # the last one, because the relay then blocks this address for a minute
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Alice and Bob chat, and nine attacks fail.")
    parser.add_argument("--step", action="store_true", help="wait for Enter after each part")
    step = parser.parse_args().step
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8")  # for a check mark in a Windows log
    print(paint(BOLD, "Secure Chat v2, live: the real relay and the real client"))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        demo = Demo(Path(folder))
        try:
            demo.wait_for_the_relay()
            for part in PARTS:
                if step:
                    print(CLEAR_SCREEN, end="")
                part(demo)
                if step:
                    input(paint(DIM, "\n  Enter to go on "))
        except KeyboardInterrupt:
            raise SystemExit("\nStopped before the end.") from None
        finally:
            demo.relay.terminate()
            demo.relay.wait()
    print(CLEAR_SCREEN if step else "")
    for number, title in enumerate(demo.attacks, 1):
        say(f"{paint(GREEN, '✓')} {number}  {title}")
    print(f"\n{paint(GREEN, f'{len(demo.attacks)} attacks tried, {len(demo.attacks)} stopped.')}")
    print("What this does not show is in docs/SECURITY_CLAIMS_AND_LIMITATIONS.md.")


if __name__ == "__main__":
    main()
