"""IoTShield security gateway.

Subscribes to the incoming telemetry topic, validates every message and
publishes ONLY the messages that pass to the verified topic.

Validation order (first failure wins, nothing later runs):

    1. size limit            schema.payload_too_large
    2. UTF-8 decoding        schema.invalid_encoding
    3. JSON parsing          schema.invalid_json
    4. JSON object?          schema.not_json_object
    5. fields / types        schema.*
    6. JWT                   jwt.*      (authentication + device-identity binding)
    7. HMAC-SHA256           hmac.*     (integrity of every field incl. the JWT)
    8. replay counter check  replay.*   (read-only check, no state change)
    9. forward to verified topic         forward.publish_failed
   10. commit counter                    (only now does state advance)

Cheap structural checks come first so malformed junk never reaches crypto code;
authentication precedes integrity so impersonation is reported as such; the
replay check comes after the HMAC because an unauthenticated message must never
be able to influence (or probe) counter state.

The class ``SecurityGateway`` has no MQTT dependency (the publish function is
injected), which is what makes it fully testable without a broker.
``GatewayMQTTApp`` is the thin Paho wrapper used by ``main()``.
"""
from __future__ import annotations

import json
import sys
import threading
from dataclasses import dataclass
from typing import Callable

from config.settings import ConfigError, Settings, load_settings
from security.decision_log import ACCEPT, REJECT, DecisionLogger
from security.hmac_security import HMACValidationError, verify_hmac
from security.jwt_security import JWTValidationError, verify_device_token
from security.replay_protection import (
    PersistentReplayProtector,
    ReplayError,
    ReplayProtector,
    ReplayStateError,
)
from security.telemetry import (
    DEVICE_ID_PATTERN,
    MAX_PAYLOAD_BYTES,
    SENSOR_FIELDS,
    SchemaError,
    iso_utc,
    validate_telemetry_fields,
)

MQTT_ERR_SUCCESS = 0
PublishFn = Callable[[str, str], None]  # (topic, json_text) -> None, raises on failure


@dataclass(frozen=True)
class Decision:
    """Outcome of validating one message."""

    accepted: bool
    reason: str = ""
    stage: str = ""
    device_id: str | None = None
    counter: int | None = None
    detail: str = ""

    @property
    def decision(self) -> str:
        return ACCEPT if self.accepted else REJECT


@dataclass(frozen=True)
class LabContext:
    """Optional test-case metadata attached to a message by the lab / tests."""

    test_id: str
    attack_type: str
    expected_decision: str = ""
    expected_reason: str = ""
    control_tested: str = ""


def _reject_json_constant(name: str):
    raise ValueError(f"non-standard JSON constant {name}")  # NaN / Infinity


class SecurityGateway:
    """Validates telemetry and forwards only verified messages."""

    def __init__(
        self,
        *,
        jwt_secret: str,
        hmac_key: str,
        verified_topic: str,
        publish_fn: PublishFn,
        replay: ReplayProtector | None = None,
        logger: DecisionLogger | None = None,
        events_topic: str | None = None,
    ) -> None:
        if not jwt_secret or not hmac_key:
            raise ValueError("jwt_secret and hmac_key are required")
        self._jwt_secret = jwt_secret
        self._hmac_key = hmac_key
        self.verified_topic = verified_topic
        self._publish = publish_fn
        self.replay = replay or ReplayProtector()
        self.logger = logger
        self.events_topic = events_topic or None
        self._lock = threading.Lock()  # one message at a time: check -> forward -> commit is atomic

    # ------------------------------------------------------------------ public

    def process(self, payload: bytes | bytearray | str, context: LabContext | None = None) -> Decision:
        """Validate one raw payload. Never raises; internal errors fail closed (REJECT)."""
        with self._lock:
            try:
                decision = self._evaluate(payload)
            except Exception as exc:  # noqa: BLE001 - fail closed on ANY unexpected error
                decision = Decision(False, "gateway.internal_error", "internal", detail=type(exc).__name__)
        self._log(decision, context)
        self._emit_event(decision)
        return decision

    def _emit_event(self, decision: Decision) -> None:
        """Publish a small decision record for dashboards (Node-RED etc.).

        Only controlled values are sent: decision, reason code, stage, a validated device id and
        counter. Never the payload, token or signature. A failure here must not change the decision.
        """
        if self.events_topic is None:
            return
        event = {
            "ts": iso_utc(),
            "decision": decision.decision,
            "reason": decision.reason or None,
            "stage": decision.stage,
            "device_id": decision.device_id,
            "counter": decision.counter,
        }
        try:
            self._publish(self.events_topic, json.dumps(event, separators=(",", ":")))
        except Exception as exc:  # noqa: BLE001 - dashboards are optional; report, do not fail the message
            print(f"[gateway] could not publish decision event: {type(exc).__name__}", file=sys.stderr)

    # ----------------------------------------------------------------- pipeline

    def _evaluate(self, payload: bytes | bytearray | str) -> Decision:
        raw = payload.encode("utf-8", "replace") if isinstance(payload, str) else bytes(payload)
        if len(raw) > MAX_PAYLOAD_BYTES:
            return Decision(False, "schema.payload_too_large", "schema")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return Decision(False, "schema.invalid_encoding", "schema")
        try:
            message = json.loads(text, parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            return Decision(False, "schema.invalid_json", "schema")
        if not isinstance(message, dict):
            return Decision(False, "schema.not_json_object", "schema")

        device_id = message.get("device_id")
        known_device = device_id if isinstance(device_id, str) and DEVICE_ID_PATTERN.match(device_id) else None
        raw_counter = message.get("counter")
        known_counter = raw_counter if isinstance(raw_counter, int) and not isinstance(raw_counter, bool) else None

        def reject(reason: str, stage: str, detail: str = "") -> Decision:
            return Decision(False, reason, stage, known_device, known_counter, detail)

        try:
            validate_telemetry_fields(message)
        except SchemaError as exc:
            return reject(exc.code, "schema", exc.detail)
        try:
            verify_device_token(message.get("jwt"), self._jwt_secret, message["device_id"])
        except JWTValidationError as exc:
            return reject(exc.code, "jwt")
        try:
            verify_hmac(message, self._hmac_key)
        except HMACValidationError as exc:
            return reject(exc.code, "hmac")
        try:
            counter = self.replay.check(message["device_id"], message["counter"])
        except ReplayError as exc:
            return reject(exc.code, "replay")

        # Forward only the sensor data: subscribers do not need (or get) credentials.
        verified = {name: message[name] for name in SENSOR_FIELDS}
        verified["verified_at"] = iso_utc()
        try:
            self._publish(self.verified_topic, json.dumps(verified, separators=(",", ":")))
        except Exception as exc:  # noqa: BLE001 - broker/network failure: do NOT advance the counter
            return reject("forward.publish_failed", "forward", type(exc).__name__)

        detail = ""
        try:
            self.replay.commit(message["device_id"], counter)
        except ReplayStateError:
            detail = "replay_state_not_persisted"  # forwarded and blocked in memory; disk write failed
        return Decision(True, "", "accepted", message["device_id"], counter, detail)

    def _log(self, decision: Decision, context: LabContext | None) -> None:
        if self.logger is None:
            return
        extras = {}
        if context is not None:
            extras = {
                "test_id": context.test_id,
                "attack_type": context.attack_type,
                "expected_decision": context.expected_decision,
                "expected_reason": context.expected_reason,
                "control_tested": context.control_tested,
            }
        self.logger.record(
            decision=decision.decision,
            reason=decision.reason,
            stage=decision.stage,
            device_id=decision.device_id,
            counter=decision.counter,
            detail=decision.detail,
            **extras,
        )


# --------------------------------------------------------------------- MQTT wrapper


class GatewayMQTTApp:
    """Connects a gateway to a broker using the Paho 2.x callback API (VERSION2)."""

    def __init__(self, settings: Settings, client=None, logger: DecisionLogger | None = None) -> None:
        self.settings = settings
        if client is None:
            from common.mqtt_client import create_client

            client = create_client(settings, "gateway")
        self.client = client
        self.logger = logger or DecisionLogger(settings.gateway_log_file, settings.results_csv_file, echo=True)
        replay = (
            PersistentReplayProtector(settings.replay_state_file)
            if settings.replay_state_file
            else ReplayProtector()
        )
        self.gateway = SecurityGateway(
            jwt_secret=settings.jwt_secret,
            hmac_key=settings.hmac_key,
            verified_topic=settings.verified_topic,
            publish_fn=self._publish_verified,
            replay=replay,
            logger=self.logger,
            events_topic=settings.events_topic,
        )
        self._stopping = False
        client.on_connect = self.on_connect
        client.on_disconnect = self.on_disconnect
        client.on_message = self.on_message

    def _publish_verified(self, topic: str, payload: str) -> None:
        info = self.client.publish(topic, payload, qos=self.settings.qos, retain=False)
        if info.rc != MQTT_ERR_SUCCESS:
            raise RuntimeError(f"publish rc={info.rc}")

    # Paho 2.x VERSION2 callback signatures ------------------------------------
    def on_connect(self, client, userdata, flags, reason_code, properties=None) -> None:
        from common.mqtt_client import reason_failed

        if reason_failed(reason_code):
            print(f"[gateway] broker refused the connection: {reason_code}. "
                  "Check MQTT_USERNAME / MQTT_PASSWORD and the broker's access rules.", file=sys.stderr)
            return
        client.subscribe(self.settings.incoming_topic, qos=self.settings.qos)  # also after reconnects
        print(f"[gateway] connected; listening on {self.settings.incoming_topic}")

    def on_disconnect(self, client, userdata, disconnect_flags, reason_code, properties=None) -> None:
        if self._stopping:
            return
        print(f"[gateway] disconnected ({reason_code}); the client will retry automatically", file=sys.stderr)

    def on_message(self, client, userdata, message) -> None:
        # Must never raise: an exception here would kill the network thread.
        self.gateway.process(message.payload)

    def run(self) -> int:
        from common.mqtt_client import describe_connect_error

        try:
            self.client.connect(self.settings.mqtt_host, self.settings.mqtt_port, keepalive=60)
        except OSError as exc:  # includes ssl.SSLError and ConnectionRefusedError
            print(f"[gateway] {describe_connect_error(exc, self.settings)}", file=sys.stderr)
            return 1
        try:
            self.client.loop_forever()
        except KeyboardInterrupt:
            print("\n[gateway] stopping (Ctrl+C)")
        finally:
            self._stopping = True
            self.client.disconnect()
        return 0


def main() -> int:
    try:
        settings = load_settings(require_secrets=True)
        app = GatewayMQTTApp(settings)
    except (ConfigError, ReplayStateError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - e.g. MQTTDependencyError
        print(f"Cannot start gateway: {exc}", file=sys.stderr)
        return 2
    print(f"[gateway] {settings.describe()}")
    if settings.events_topic:
        print(f"[gateway] publishing decision events (reason codes only) to {settings.events_topic}")
    print(f"[gateway] writing {settings.gateway_log_file.name} and {settings.results_csv_file.name} in {settings.gateway_log_file.parent}")
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
