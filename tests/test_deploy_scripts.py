"""The server's scripts and units, without a server.

``secure-chat-deploy`` runs for real, inside a scratch folder. Docker, the AWS CLI and
systemd are stand-ins that write down how they were called.
"""

from __future__ import annotations

import subprocess
from configparser import ConfigParser
from pathlib import Path

import pytest

DEPLOY = Path(__file__).parent.parent / "deploy"
VOLUME = "secure-chat_pgdata"

STAND_INS = {
    "docker": 'case "$*" in "volume ls"*) [ "$VOLUMES" != error ] && echo "$VOLUMES" ;; esac',
    # `aws s3 sync <from> <to>`: the files that Terraform uploads.
    "aws": 'cp -R "$DEPLOY/bin" "$DEPLOY/systemd" "$DEPLOY/postgres" "$RELEASE" "$4"',
    "secure-chat-secrets": "true",
    "secure-chat-backup": 'exit "$BACKUP_EXIT"',
    "systemctl": "true",
    "curl": "echo 203.0.113.7",
    "getent": "echo 203.0.113.7 STREAM relay.example.org",
    "sha256sum": "cat >/dev/null; echo 0123 -",
}


class Host:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.log = root / "calls.log"
        self.stack = root / "opt/secure-chat/stack"
        for folder in ("bin", "secrets", "etc/secure-chat", "etc/systemd/system", "usr/local/bin"):
            (root / folder).mkdir(parents=True)
        for name, body in STAND_INS.items():
            script = root / "bin" / name
            script.write_text(f'#!/bin/sh\necho "{name} $*" >>"$CALLS"\n{body}\n')
            script.chmod(0o755)
        for secret in ("invite_token", "db_app_password"):
            (root / "secrets" / secret).write_text("only for this test")
        (root / "etc/secure-chat/bootstrap.env").write_text(
            "CONFIG_URI=s3://bucket/config\nAWS_REGION=ap-south-1\n"
        )
        (root / "release.env").write_text(
            "RELAY_IMAGE=ghcr.io/example/relay@sha256:0\n"
            f"SECURE_CHAT_DOMAIN=relay.example.org\nSECRETS_DIR={root}/secrets\n"
        )

    def deploy(self, *, volumes: str, backup_exit: int = 0) -> tuple[int, list[str]]:
        """The exit status, and what the script did to the database and the relay, in order."""
        environment = {
            "PATH": f"{self.root / 'bin'}:/usr/bin:/bin",
            "SECURE_CHAT_ROOT": str(self.root),
            "CALLS": str(self.log),
            "DEPLOY": str(DEPLOY),
            "RELEASE": str(self.root / "release.env"),
            "VOLUMES": volumes,
            "BACKUP_EXIT": str(backup_exit),
        }
        script = ["bash", str(DEPLOY / "bin/secure-chat-deploy")]
        status = subprocess.run(script, env=environment, capture_output=True, check=False)
        steps = []
        for call in self.log.read_text().splitlines():
            if call.startswith("secure-chat-backup"):
                steps.append("back up")
            elif " up " in call:
                steps.append(f"start {call.split()[-1]}")
        return status.returncode, steps


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def test_the_first_deploy_has_nothing_to_back_up(host: Host):
    assert host.deploy(volumes="") == (0, ["start relay", "start caddy"])
    assert (host.root / "opt/secure-chat/deployed").exists()


def test_a_later_deploy_backs_up_before_the_migration(host: Host):
    # Also when PostgreSQL was stopped: it is started first. Starting the relay migrates.
    expected = ["start postgres", "back up", "start relay", "start caddy"]
    assert host.deploy(volumes=VOLUME) == (0, expected)


@pytest.mark.parametrize(
    ("volumes", "backup_exit", "steps"),
    [("error", 0, []), (VOLUME, 1, ["start postgres", "back up"])],
    ids=["docker does not answer", "the backup fails"],
)
def test_without_a_backup_nothing_is_migrated(host: Host, volumes, backup_exit, steps):
    status, done = host.deploy(volumes=volumes, backup_exit=backup_exit)
    assert status != 0
    assert done == steps


@pytest.mark.parametrize("unit", ["secure-chat.service", "secure-chat-backup.service"])
def test_a_unit_that_fails_when_nobody_watches_sends_an_email(unit):
    config = ConfigParser(interpolation=None, strict=False)
    config.read(DEPLOY / "systemd" / unit)
    assert config["Unit"]["OnFailure"] == "secure-chat-alert@%n.service"
    assert (DEPLOY / "systemd/secure-chat-alert@.service").is_file()
