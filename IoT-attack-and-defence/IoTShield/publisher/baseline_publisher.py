"""BASELINE publisher - telemetry WITHOUT application-layer security.

*** Demonstration only. No JWT, no HMAC. Do not use this pattern in production. ***

It exists so you can compare: the IoTShield gateway rejects every message from this
publisher (no token, no signature), while an unprotected subscriber would accept
anything, including forged or replayed data. Run it only against your own lab broker.

Usage (project root):  py -m publisher.baseline_publisher --count 5
"""
from __future__ import annotations

import argparse
import sys

from common.mqtt_client import MQTTDependencyError
from config.settings import ConfigError, load_settings
from publisher.runner import run_publisher
from security.telemetry import (
    DEVICE_ID_PATTERN,
    encode_message,
    generate_reading,
    make_baseline_message,
)

BANNER = "BASELINE publisher: NO JWT / NO HMAC - lab demonstration of an unprotected device"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=BANNER)
    parser.add_argument("--count", type=int, default=5, help="messages to send (0 = until Ctrl+C)")
    parser.add_argument("--interval", type=float, help="seconds between messages")
    parser.add_argument("--device-id", help="device identifier (default: DEVICE_ID setting)")
    args = parser.parse_args(argv)

    try:
        settings = load_settings(require_secrets=False)  # this publisher never needs the keys
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    device_id = args.device_id or settings.device_id
    if not DEVICE_ID_PATTERN.match(device_id):
        print("Configuration error: device id may only contain letters, digits, _ and -", file=sys.stderr)
        return 2

    print(f"[baseline] {BANNER}")
    print(f"[baseline] {settings.describe()} device={device_id}")

    next_counter = {"value": 0}

    def first_counter() -> int:
        next_counter["value"] += 1
        return next_counter["value"]

    readings: dict[int, tuple[float, float]] = {}

    def build_payload(counter: int) -> bytes:
        readings[counter] = generate_reading()
        temperature, humidity = readings[counter]
        return encode_message(make_baseline_message(device_id, temperature, humidity, counter))

    def describe(counter: int) -> str:
        temperature, humidity = readings[counter]
        return f"{device_id} counter={counter} temp={temperature}C humidity={humidity}%"

    try:
        return run_publisher(
            settings=settings,
            role="baseline",
            build_payload=build_payload,
            first_counter=first_counter,
            count=args.count,
            interval=args.interval or settings.publish_interval_seconds,
            qos=settings.qos,
            describe=describe,
        )
    except MQTTDependencyError as exc:
        print(f"Cannot start: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
