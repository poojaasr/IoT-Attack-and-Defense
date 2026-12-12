"""Configuration: secrets are mandatory, TLS cannot be silently disabled for remote brokers."""
from __future__ import annotations

import pytest

from config.settings import ConfigError, load_env_file, load_settings

GOOD = {"JWT_SECRET": "a" * 40, "HMAC_KEY": "b" * 40}


def test_defaults_for_local_lab():
    s = load_settings(environ=dict(GOOD))
    assert (s.mqtt_host, s.mqtt_port, s.tls_enabled, s.qos) == ("localhost", 1883, False, 1)
    assert s.incoming_topic == "iotshield/device001/telemetry"
    assert s.verified_topic == "iotshield/device001/verified"


def test_events_topic_default_and_can_be_disabled():
    assert load_settings(environ=dict(GOOD)).events_topic == "iotshield/device001/events"
    assert load_settings(environ={**GOOD, "TOPIC_EVENTS": ""}).events_topic == ""


@pytest.mark.parametrize("topic", ["iotshield/device001/telemetry", "iotshield/device001/verified", "a/#"])
def test_events_topic_must_not_loop_or_use_wildcards(topic):
    with pytest.raises(ConfigError):
        load_settings(environ={**GOOD, "TOPIC_EVENTS": topic})


def test_remote_broker_defaults_to_tls_on_port_8883():
    s = load_settings(environ={**GOOD, "MQTT_HOST": "broker.example.org"})
    assert s.tls_enabled and s.mqtt_port == 8883


def test_plain_text_to_remote_broker_is_refused():
    with pytest.raises(ConfigError, match="loopback"):
        load_settings(environ={**GOOD, "MQTT_HOST": "broker.example.org", "MQTT_TLS_ENABLED": "false"})


@pytest.mark.parametrize("env,text", [
    ({}, "JWT_SECRET is not set"),
    ({"JWT_SECRET": "a" * 40}, "HMAC_KEY is not set"),
    ({"JWT_SECRET": "short", "HMAC_KEY": "b" * 40}, "at least"),
    ({"JWT_SECRET": "CHANGE_ME_" + "a" * 40, "HMAC_KEY": "b" * 40}, "placeholder"),
    ({"JWT_SECRET": "a" * 40, "HMAC_KEY": "a" * 40}, "different"),
])
def test_missing_or_weak_secrets_stop_startup(env, text):
    with pytest.raises(ConfigError, match=text):
        load_settings(environ=env)


def test_secrets_are_optional_for_baseline_and_subscriber():
    assert load_settings(require_secrets=False, environ={}).jwt_secret == ""


def test_secrets_are_hidden_from_repr():
    text = repr(load_settings(environ={**GOOD, "MQTT_PASSWORD": "pw-123"}))
    assert "a" * 40 not in text and "pw-123" not in text


@pytest.mark.parametrize("env", [
    {"MQTT_PORT": "abc"}, {"MQTT_PORT": "70000"}, {"MQTT_QOS": "3"},
    {"TOPIC_INCOMING": "a/#"}, {"TOPIC_INCOMING": "same", "TOPIC_VERIFIED": "same"},
    {"JWT_LIFETIME_SECONDS": "0"}, {"MQTT_TLS_ENABLED": "maybe"},
])
def test_invalid_values_are_rejected(env):
    with pytest.raises(ConfigError):
        load_settings(environ={**GOOD, **env})


def test_env_file_is_parsed_and_environment_wins(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(f"# comment\nJWT_SECRET={'a' * 40}\nHMAC_KEY='{'b' * 40}'\nDEVICE_ID=from_file\n",
                        encoding="utf-8")
    assert load_env_file(env_file)["HMAC_KEY"] == "b" * 40
    monkeypatch.setenv("DEVICE_ID", "from_env")
    assert load_settings(env_file=env_file).device_id == "from_env"


def test_malformed_env_file_line_is_reported(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("NOT A PAIR\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="line 1"):
        load_env_file(env_file)
