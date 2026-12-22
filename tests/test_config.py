"""Settings: secrets from files, and the checks that refuse an unsafe production relay."""

from __future__ import annotations

from dataclasses import fields

import pytest
from sqlalchemy.engine import make_url

from secure_chat_foundation.config import ENV_VARIABLES, InsecureConfiguration, Settings

GOOD_TOKEN = "t" * 43
PASSWORD = "p@ss:word/with#specials"


def production(**overrides) -> Settings:
    values = {
        "environment": "production",
        "database_url": "postgresql+psycopg://secure_chat_app@postgres:5432/secure_chat",
        "allowed_origins": ("https://chat.example.org",),
        "invite_token": GOOD_TOKEN,
        "forwarded_allow_ips": "172.30.0.0/24",
    }
    values.update(overrides)
    return Settings(**values)


def test_a_hardened_production_configuration_is_accepted():
    settings = production()
    settings.require_safe_for_environment()
    assert settings.production_problems() == []
    assert settings.docs_enabled is False
    assert settings.migrate_on_startup is False


@pytest.mark.parametrize(
    ("overrides", "problem"),
    [
        ({"database_url": "sqlite:///./relay.db"}, "SQLite"),
        ({"allowed_origins": ()}, "disables the Origin check"),
        ({"allowed_origins": ("http://chat.example.org",)}, "not https"),
        ({"allowed_origins": ("https://localhost",)}, "loopback"),
        ({"allowed_origins": ("https://relay.localhost",)}, "loopback"),
        ({"invite_token": None}, "invite-only"),
        ({"invite_token": "short"}, "shorter than 32"),
        ({"forwarded_allow_ips": "10.0.0.1, *"}, "spoof"),
        ({"forwarded_allow_ips": None}, "share the proxy's address"),
        ({"forwarded_allow_ips": "0.0.0.0/0"}, "trusts every address"),
        ({"forwarded_allow_ips": "::/0"}, "trusts every address"),
        ({"forwarded_allow_ips": "caddy"}, "not an address"),
    ],
)
def test_unsafe_production_settings_are_refused(overrides, problem):
    with pytest.raises(InsecureConfiguration, match=problem):
        production(**overrides).require_safe_for_environment()


def test_the_relay_will_not_start_with_unsafe_production_settings(tmp_path):
    from secure_chat_foundation.api.app import create_app

    with pytest.raises(InsecureConfiguration, match="SQLite"):
        create_app(production(database_url=f"sqlite:///{tmp_path / 'relay.db'}"))


def test_development_defaults_stay_convenient():
    settings = Settings()
    settings.require_safe_for_environment()
    assert settings.docs_enabled is True
    assert settings.migrate_on_startup is True
    assert settings.invite_token is None


def test_secrets_can_come_from_files_and_never_appear_in_repr(tmp_path):
    token_file = tmp_path / "invite_token"
    token_file.write_text(GOOD_TOKEN + "\n")
    password_file = tmp_path / "db_password"
    password_file.write_text(PASSWORD + "\n")
    settings = Settings.from_env(
        {
            "SECURE_CHAT_ENV": "production",
            "SECURE_CHAT_DATABASE_URL": "postgresql+psycopg://app@postgres:5432/secure_chat",
            "SECURE_CHAT_DATABASE_PASSWORD_FILE": str(password_file),
            "SECURE_CHAT_INVITE_TOKEN_FILE": str(token_file),
            "SECURE_CHAT_ALLOWED_ORIGINS": "https://chat.example.org",
            "SECURE_CHAT_FORWARDED_ALLOW_IPS": "172.30.0.0/24",
        }
    )
    assert settings.invite_token == GOOD_TOKEN
    assert make_url(settings.database_url).password == PASSWORD
    assert PASSWORD not in settings.safe_database_url
    # repr() ends up in tracebacks and debug logs.
    assert GOOD_TOKEN not in repr(settings)
    assert PASSWORD not in repr(settings)
    settings.require_safe_for_environment()


def test_a_secret_given_twice_is_refused(tmp_path):
    token_file = tmp_path / "invite_token"
    token_file.write_text(GOOD_TOKEN)
    with pytest.raises(ValueError, match="not both"):
        Settings.from_env(
            {
                "SECURE_CHAT_INVITE_TOKEN": GOOD_TOKEN,
                "SECURE_CHAT_INVITE_TOKEN_FILE": str(token_file),
            }
        )


def test_an_empty_secret_file_is_refused(tmp_path):
    empty = tmp_path / "invite_token"
    empty.write_text("\n")
    with pytest.raises(ValueError, match="empty"):
        Settings.from_env({"SECURE_CHAT_INVITE_TOKEN_FILE": str(empty)})


@pytest.mark.parametrize(
    ("environ", "message"),
    [
        ({"SECURE_CHAT_ENV": "prod"}, "unknown environment"),
        ({"SECURE_CHAT_ENABLE_DOCS": "maybe"}, "boolean"),
        ({"SECURE_CHAT_LOG_FORMAT": "xml"}, "log format"),
        ({"SECURE_CHAT_PORT": "70000"}, "out of range"),
        ({"SECURE_CHAT_RATE_LIMIT_REQUESTS": "0"}, "positive"),
        ({"SECURE_CHAT_MAX_ACTIVE_DEVICES": "0"}, "positive"),
        ({"SECURE_CHAT_PURGE_INTERVAL_SECONDS": "-1"}, "0 .off. or positive"),
    ],
)
def test_malformed_settings_are_refused(environ, message):
    with pytest.raises(ValueError, match=message):
        Settings.from_env(environ)


def test_from_env_reads_the_deployment_settings():
    settings = Settings.from_env(
        {
            "SECURE_CHAT_HOST": "0.0.0.0",  # noqa: S104 - the container listens on all interfaces
            "SECURE_CHAT_PORT": "9000",
            "SECURE_CHAT_FORWARDED_ALLOW_IPS": "172.30.0.0/24",
            "SECURE_CHAT_LOG_FORMAT": "JSON",
            "SECURE_CHAT_PURGE_INTERVAL_SECONDS": "0",
            "SECURE_CHAT_AUTO_MIGRATE": "false",
            "SECURE_CHAT_ENABLE_DOCS": "yes",
            "SECURE_CHAT_ALLOWED_ORIGINS": "https://a.example, https://b.example",
        }
    )
    assert (settings.host, settings.port) == ("0.0.0.0", 9000)  # noqa: S104
    assert settings.forwarded_allow_ips == "172.30.0.0/24"
    assert settings.log_format == "json"
    assert settings.purge_interval_seconds == 0
    assert settings.migrate_on_startup is False
    assert settings.docs_enabled is True
    assert settings.allowed_origins == ("https://a.example", "https://b.example")


def test_unset_variables_keep_the_defaults():
    # Every default is written once, on the dataclass: from_env must not repeat them.
    assert Settings.from_env({}) == Settings()


def test_every_setting_can_come_from_the_environment():
    from_variables = {field_name for field_name, _parse in ENV_VARIABLES.values()}
    secrets = {"invite_token"}
    assert from_variables | secrets == {setting.name for setting in fields(Settings)}
