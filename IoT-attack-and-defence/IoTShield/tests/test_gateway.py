"""Gateway: acceptance, rejection, no forwarding of rejected data, logging, fail-closed behaviour."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from config.settings import load_settings
from security.hmac_security import sign_message
from security.replay_protection import ReplayProtector
from security.security_gateway import GatewayMQTTApp, LabContext, SecurityGateway


def _log_lines(logger) -> list[dict]:
    return [json.loads(line) for line in logger.log_path.read_text(encoding="utf-8").splitlines()]


def _csv_rows(logger) -> list[dict]:
    with logger.csv_path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


# ------------------------------------------------------------------ acceptance

def test_valid_message_is_accepted_and_forwarded(gateway, make_message, encode, forwarded):
    decision = gateway.process(encode(make_message(1)))
    assert decision.accepted and decision.reason == "" and decision.counter == 1
    assert len(forwarded) == 1
    topic, payload = forwarded[0]
    assert topic == "iotshield/test/verified"
    verified = json.loads(payload)
    assert verified["device_id"] == "device001" and verified["temperature"] == 25.4 and verified["counter"] == 1


def test_forwarded_message_carries_no_credentials(gateway, make_message, encode, forwarded):
    gateway.process(encode(make_message(1)))
    verified = json.loads(forwarded[0][1])
    assert "jwt" not in verified and "hmac" not in verified


def test_increasing_counters_are_all_accepted(gateway, make_message, encode, forwarded):
    results = [gateway.process(encode(make_message(n))).accepted for n in (1, 2, 3, 10)]
    assert results == [True] * 4 and len(forwarded) == 4


# ------------------------------------------------------------------- rejection

def _tampered(message: dict, **changes) -> dict:
    return {**message, **changes}


@pytest.mark.parametrize("name,build,reason", [
    ("no jwt", lambda m, k: {x: v for x, v in m.items() if x not in ("jwt", "hmac")}, "jwt.missing_token"),
    ("altered temperature", lambda m, k: _tampered(m, temperature=60.0), "hmac.invalid_signature"),
    ("altered counter", lambda m, k: _tampered(m, counter=99), "hmac.invalid_signature"),
    ("missing hmac", lambda m, k: {x: v for x, v in m.items() if x != "hmac"}, "hmac.missing_hmac"),
    ("wrong hmac key", lambda m, k: sign_message(m, "w" * 40), "hmac.invalid_signature"),
    ("device relabelled", lambda m, k: _tampered(m, device_id="device002"), "jwt.device_mismatch"),
    ("extra field", lambda m, k: _tampered(m, extra="x"), "schema.unexpected_fields"),
    ("string counter", lambda m, k: sign_message({**m, "counter": "1"}, k["hmac"]), "replay.invalid_counter_type"),
    ("bool counter", lambda m, k: sign_message({**m, "counter": True}, k["hmac"]), "replay.invalid_counter_type"),
])
def test_invalid_telemetry_is_rejected_and_not_forwarded(
    gateway, make_message, encode, forwarded, keys, name, build, reason
):
    decision = gateway.process(encode(build(make_message(1), keys)))
    assert not decision.accepted, name
    assert decision.reason == reason, name
    assert forwarded == [], f"{name}: rejected message must not be forwarded"


def test_expired_token_is_rejected(gateway, make_message, encode, forwarded):
    old = datetime.now(timezone.utc) - timedelta(seconds=600)
    decision = gateway.process(encode(make_message(1, now=old, lifetime=60)))
    assert decision.reason == "jwt.expired_token" and forwarded == []


def test_replayed_message_is_rejected_but_original_was_accepted(gateway, make_message, encode, forwarded):
    payload = encode(make_message(1))
    assert gateway.process(payload).accepted
    replay = gateway.process(payload)
    assert replay.reason == "replay.duplicate_counter"
    assert len(forwarded) == 1


def test_older_counter_is_rejected(gateway, make_message, encode, forwarded):
    gateway.process(encode(make_message(5)))
    decision = gateway.process(encode(make_message(3)))
    assert decision.reason == "replay.counter_out_of_order" and len(forwarded) == 1


def test_rejected_messages_do_not_advance_the_counter(gateway, make_message, encode):
    gateway.process(encode(_tampered(make_message(50), temperature=1.0)))  # bad HMAC
    assert gateway.replay.last_counter("device001") is None
    assert gateway.process(encode(make_message(1))).accepted  # low counter still fine


@pytest.mark.parametrize("payload,reason", [
    (b"", "schema.invalid_json"),
    (b"not json", "schema.invalid_json"),
    (b"\xff\xfe", "schema.invalid_encoding"),
    (b"[1,2]", "schema.not_json_object"),
    (b'"text"', "schema.not_json_object"),
    (b"null", "schema.not_json_object"),
    (b'{"device_id":"device001","temperature":NaN}', "schema.invalid_json"),
    (b"{" * 5000, "schema.payload_too_large"),
    (b"[" * 1000, "schema.invalid_json"),
])
def test_malformed_payloads_are_rejected_gracefully(gateway, forwarded, payload, reason):
    decision = gateway.process(payload)
    assert not decision.accepted and decision.reason == reason and forwarded == []


def test_out_of_range_and_bad_types_are_rejected(gateway, make_message, encode, forwarded):
    for field, value, reason in [("temperature", 1e9, "schema.value_out_of_range"),
                                 ("humidity", "61", "schema.invalid_field_type"),
                                 ("humidity", True, "schema.invalid_field_type"),
                                 ("timestamp", "yesterday", "schema.invalid_timestamp"),
                                 ("device_id", "dev\nice", "schema.invalid_device_id")]:
        assert gateway.process(encode({**make_message(1), field: value})).reason == reason
    assert forwarded == []


# ------------------------------------------------------------- failure handling

def test_broker_publish_failure_rejects_and_keeps_counter(keys, make_message, encode, logger):
    def failing_publish(topic, payload):
        raise ConnectionError("broker down")

    gateway = SecurityGateway(jwt_secret=keys["jwt"], hmac_key=keys["hmac"], verified_topic="v",
                              publish_fn=failing_publish, logger=logger)
    payload = encode(make_message(1))
    decision = gateway.process(payload)
    assert decision.reason == "forward.publish_failed" and gateway.replay.last_counter("device001") is None
    gateway._publish = lambda topic, body: None  # broker recovers: the same message may be retried
    assert gateway.process(payload).accepted


def test_unexpected_internal_error_fails_closed(keys, make_message, encode, forwarded, logger):
    class BrokenReplay(ReplayProtector):
        def check(self, device_id, counter):
            raise RuntimeError("boom")

    gateway = SecurityGateway(jwt_secret=keys["jwt"], hmac_key=keys["hmac"], verified_topic="v",
                              publish_fn=lambda t, p: forwarded.append((t, p)),
                              replay=BrokenReplay(), logger=logger)
    decision = gateway.process(encode(make_message(1)))
    assert not decision.accepted and decision.reason == "gateway.internal_error" and forwarded == []


def test_gateway_requires_both_secrets():
    with pytest.raises(ValueError):
        SecurityGateway(jwt_secret="", hmac_key="x", verified_topic="v", publish_fn=lambda t, p: None)


# --------------------------------------------------------------------- logging

def test_every_decision_is_logged_with_reason(gateway, make_message, encode, logger):
    gateway.process(encode(make_message(1)))
    gateway.process(encode(_tampered(make_message(2), humidity=1.0)))
    gateway.process(b"garbage")
    lines = _log_lines(logger)
    assert [(l["decision"], l["reason"]) for l in lines] == [
        ("ACCEPT", None), ("REJECT", "hmac.invalid_signature"), ("REJECT", "schema.invalid_json")]
    assert lines[0]["device_id"] == "device001" and lines[0]["counter"] == 1
    assert lines[1]["stage"] == "hmac" and lines[2]["device_id"] is None
    assert all(l["ts"].endswith("Z") and l["test_id"] == "LIVE" for l in lines)
    assert len(_csv_rows(logger)) == 3


def test_log_records_test_case_metadata(gateway, make_message, encode, logger):
    context = LabContext("T-1", "tampering", "REJECT", "hmac.invalid_signature", "integrity")
    gateway.process(encode(_tampered(make_message(1), temperature=3.0)), context)
    row = _csv_rows(logger)[0]
    assert (row["test_id"], row["attack_type"], row["result"]) == ("T-1", "tampering", "PASS")
    assert row["rejection_reason"] == "hmac.invalid_signature" and row["control_tested"] == "integrity"


def test_wrong_expectation_is_reported_as_fail(gateway, make_message, encode, logger):
    gateway.process(encode(make_message(1)), LabContext("T-2", "control", "REJECT", "", "x"))
    assert _csv_rows(logger)[0]["result"] == "FAIL"


def test_logs_never_contain_secrets_or_tokens(gateway, make_message, encode, logger, keys):
    message = make_message(1)
    gateway.process(encode(message))
    gateway.process(encode({**message, "counter": 2}))
    text = logger.log_path.read_text(encoding="utf-8") + logger.csv_path.read_text(encoding="utf-8")
    for secret in (keys["jwt"], keys["hmac"], message["jwt"], message["hmac"]):
        assert secret not in text


def test_log_injection_in_device_id_is_neutralised(gateway, make_message, encode, logger):
    gateway.process(encode({**make_message(1), "device_id": "x\nFAKE ACCEPT"}))
    lines = logger.log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and "\nFAKE" not in lines[0]


# ------------------------------------------------------------ MQTT wrapper (fake client)

class FakeClient:
    """Minimal stand-in for paho.mqtt.client.Client (no network)."""

    def __init__(self, publish_rc: int = 0) -> None:
        self.published, self.subscribed = [], []
        self.publish_rc = publish_rc

    def publish(self, topic, payload, qos=0, retain=False):
        self.published.append((topic, payload, qos, retain))
        return SimpleNamespace(rc=self.publish_rc)

    def subscribe(self, topic, qos=0):
        self.subscribed.append((topic, qos))


@pytest.fixture()
def app_settings(keys, tmp_path):
    env = {"JWT_SECRET": keys["jwt"], "HMAC_KEY": keys["hmac"], "MQTT_HOST": "localhost",
           "GATEWAY_LOG_FILE": str(tmp_path / "g.log"), "RESULTS_CSV_FILE": str(tmp_path / "g.csv")}
    return load_settings(environ=env)


def test_mqtt_app_subscribes_on_connect_and_forwards_valid_messages(app_settings, make_message, encode):
    client = FakeClient()
    app = GatewayMQTTApp(app_settings, client=client)
    app.on_connect(client, None, {}, SimpleNamespace(is_failure=False))
    assert client.subscribed == [("iotshield/device001/telemetry", 1)]
    app.on_message(client, None, SimpleNamespace(payload=encode(make_message(1))))
    app.on_message(client, None, SimpleNamespace(payload=b"junk"))
    topics = [p[0] for p in client.published]
    assert topics.count("iotshield/device001/verified") == 1  # only the valid message is forwarded
    assert topics.count("iotshield/device001/events") == 2    # one decision event per message
    assert all(p[3] is False for p in client.published)       # never retained


def test_mqtt_app_does_not_subscribe_when_broker_refuses(app_settings):
    client = FakeClient()
    app = GatewayMQTTApp(app_settings, client=client)
    app.on_connect(client, None, {}, SimpleNamespace(is_failure=True))
    assert client.subscribed == []


def test_mqtt_publish_error_code_means_not_forwarded(app_settings, make_message, encode):
    client = FakeClient(publish_rc=4)  # MQTT_ERR_NO_CONN
    app = GatewayMQTTApp(app_settings, client=client)
    app.on_message(client, None, SimpleNamespace(payload=encode(make_message(1))))
    assert app.gateway.replay.last_counter("device001") is None


# ------------------------------------------------------------ decision events (dashboards)

@pytest.fixture()
def event_gateway(keys, forwarded, logger):
    return SecurityGateway(
        jwt_secret=keys["jwt"], hmac_key=keys["hmac"], verified_topic="v",
        publish_fn=lambda topic, payload: forwarded.append((topic, payload)),
        logger=logger, events_topic="iotshield/test/events",
    )


def _events(forwarded) -> list[dict]:
    return [json.loads(p) for t, p in forwarded if t == "iotshield/test/events"]


def test_every_decision_publishes_an_event(event_gateway, make_message, encode, forwarded):
    event_gateway.process(encode(make_message(1)))
    event_gateway.process(encode(_tampered(make_message(2), temperature=1.0)))
    event_gateway.process(b"garbage")
    events = _events(forwarded)
    assert [(e["decision"], e["reason"]) for e in events] == [
        ("ACCEPT", None), ("REJECT", "hmac.invalid_signature"), ("REJECT", "schema.invalid_json")]
    assert events[0]["device_id"] == "device001" and events[0]["counter"] == 1
    assert events[2]["device_id"] is None
    assert [t for t, _ in forwarded].count("v") == 1  # events never replace the forwarding rule


def test_events_contain_no_payload_token_or_signature(event_gateway, make_message, encode, forwarded, keys):
    message = make_message(1)
    event_gateway.process(encode(message))
    event_gateway.process(encode({**message, "counter": 2}))
    text = "".join(p for t, p in forwarded if t == "iotshield/test/events")
    for secret in (keys["jwt"], keys["hmac"], message["jwt"], message["hmac"]):
        assert secret not in text
    assert set(_events(forwarded)[0]) == {"ts", "decision", "reason", "stage", "device_id", "counter"}


def test_events_are_off_by_default(gateway, make_message, encode, forwarded):
    gateway.process(encode(make_message(1)))
    assert [t for t, _ in forwarded] == ["iotshield/test/verified"]


def test_event_publish_failure_does_not_change_the_decision(keys, make_message, encode, logger):
    calls = []

    def publish(topic, payload):
        calls.append(topic)
        if topic.endswith("events"):
            raise ConnectionError("events down")

    gateway = SecurityGateway(jwt_secret=keys["jwt"], hmac_key=keys["hmac"], verified_topic="v",
                              publish_fn=publish, logger=logger, events_topic="x/events")
    decision = gateway.process(encode(make_message(1)))
    assert decision.accepted and gateway.replay.last_counter("device001") == 1
    assert calls == ["v", "x/events"]
