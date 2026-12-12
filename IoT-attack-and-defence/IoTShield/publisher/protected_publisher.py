"""PROTECTED publisher - every message carries a device JWT and an HMAC-SHA256.

Per message it: reads simulated sensors, takes the next counter, creates a fresh
short-lived JWT for this device, signs all fields with HMAC-SHA256 and publishes
at QoS 1 (default), waiting for the broker's acknowledgement.

The counter is saved to ``results/.counter_<device>.json`` before each publish so
it keeps increasing across restarts (otherwise a restarted publisher would start
again at 1 and a gateway that remembers old counters would reject it as a replay).
Delete that file only if you also reset the gateway's counters.

Usage (project root):  py -m publisher.protected_publisher --count 10
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from common.mqtt_client import MQTTDependencyError
from config.settings import ConfigError, load_settings
from publisher.runner import run_publisher
from security.telemetry import DEVICE_ID_PATTERN, encode_message, generate_reading, make_protected_message


class CounterFile:
    """Persists the last used counter so it never goes backwards across restarts."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _read(self) -> int:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))["last_counter"]
        except FileNotFoundError:
            return 0
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise RuntimeError(f"Counter file {self.path} is corrupt; fix or delete it deliberately.") from exc
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise RuntimeError(f"Counter file {self.path} holds an invalid value.")
        return value

    def next(self) -> int:
        value = self._read() + 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"last_counter": value}), encoding="utf-8")
        return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IoTShield protected publisher (JWT + HMAC)")
    parser.add_argument("--count", type=int, default=10, help="messages to send (0 = until Ctrl+C)")
    parser.add_argument("--interval", type=float, help="seconds between messages (PUBLISH_INTERVAL_SECONDS)")
    parser.add_argument("--lifetime", type=int, help="JWT lifetime in seconds (JWT_LIFETIME_SECONDS)")
    parser.add_argument("--qos", type=int, choices=(0, 1, 2), help="MQTT QoS (default from MQTT_QOS, normally 1)")
    parser.add_argument("--device-id", help="device identifier (default: DEVICE_ID setting)")
    args = parser.parse_args(argv)

    try:
        settings = load_settings(require_secrets=True)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    device_id = args.device_id or settings.device_id
    if not DEVICE_ID_PATTERN.match(device_id):
        print("Configuration error: device id may only contain letters, digits, _ and -", file=sys.stderr)
        return 2
    lifetime = args.lifetime or settings.jwt_lifetime_seconds
    if not 1 <= lifetime <= 3600:
        print("Configuration error: --lifetime must be between 1 and 3600 seconds", file=sys.stderr)
        return 2

    counters = CounterFile(settings.results_csv_file.parent / f".counter_{device_id}.json")
    readings: dict[int, tuple[float, float]] = {}

    def build_payload(counter: int) -> bytes:
        readings[counter] = generate_reading()
        temperature, humidity = readings[counter]
        return encode_message(
            make_protected_message(
                device_id,
                temperature,
                humidity,
                counter,
                jwt_secret=settings.jwt_secret,
                hmac_key=settings.hmac_key,
                token_lifetime_seconds=lifetime,
            )
        )

    def describe(counter: int) -> str:
        temperature, humidity = readings[counter]
        return f"{device_id} counter={counter} temp={temperature}C humidity={humidity}% jwt+hmac"

    print("[protected] IoTShield protected publisher (JWT + HMAC-SHA256)")
    print(f"[protected] {settings.describe()} device={device_id} token_lifetime={lifetime}s")
    try:
        return run_publisher(
            settings=settings,
            role="protected",
            build_payload=build_payload,
            first_counter=counters.next,
            count=args.count,
            interval=args.interval or settings.publish_interval_seconds,
            qos=settings.qos if args.qos is None else args.qos,
            describe=describe,
        )
    except (MQTTDependencyError, RuntimeError) as exc:
        print(f"Cannot continue: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
