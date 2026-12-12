"""Verified-telemetry subscriber.

Listens on the VERIFIED topic, prints readings and optionally appends them to a CSV.

Important: a message arriving here means it passed the gateway's configured checks
(JWT, HMAC, replay counter). It does NOT mean the whole system is secure: anyone
who can publish to the verified topic on the broker bypasses the gateway, so the
broker's access rules must allow only the gateway to publish there (see docs).

Usage (project root):  py -m subscriber.verified_subscriber [--csv]
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from config.settings import ConfigError, Settings, load_settings
from security.telemetry import is_number, safe_text

CSV_FIELDS = ["device_id", "temperature", "humidity", "counter", "timestamp", "verified_at"]


def parse_verified_payload(payload: bytes) -> dict:
    """Parse and sanity-check a verified message. Raises ValueError if malformed."""
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("payload is not valid UTF-8 JSON") from None
    if not isinstance(data, dict):
        raise ValueError("payload is not a JSON object")
    if not isinstance(data.get("device_id"), str):
        raise ValueError("device_id missing or not text")
    for name in ("temperature", "humidity"):
        if not is_number(data.get(name)):
            raise ValueError(f"{name} missing or not a number")
    if isinstance(data.get("counter"), bool) or not isinstance(data.get("counter"), int):
        raise ValueError("counter missing or not an integer")
    return {name: data.get(name, "") for name in CSV_FIELDS}


def format_reading(reading: dict) -> str:
    return (
        f"[verified] {safe_text(reading['device_id'], 64)} #{reading['counter']}  "
        f"temp={reading['temperature']}C  humidity={reading['humidity']}%  "
        f"at {safe_text(reading['timestamp'], 40)}"
    )


def append_csv(path: Path, reading: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        if write_header:
            writer.writeheader()
        writer.writerow({k: safe_text(v, 64) if isinstance(v, str) else v for k, v in reading.items()})


class SubscriberApp:
    def __init__(self, settings: Settings, csv_path: Path | None, client=None) -> None:
        self.settings = settings
        self.csv_path = csv_path
        if client is None:
            from common.mqtt_client import create_client

            client = create_client(settings, "subscriber")
        self.client = client
        client.on_connect = self.on_connect
        client.on_message = self.on_message
        client.on_disconnect = self.on_disconnect
        self._stopping = False

    def on_connect(self, client, userdata, flags, reason_code, properties=None) -> None:
        from common.mqtt_client import reason_failed

        if reason_failed(reason_code):
            print(f"[subscriber] broker refused the connection: {reason_code}", file=sys.stderr)
            return
        client.subscribe(self.settings.verified_topic, qos=self.settings.qos)
        print(f"[subscriber] connected; listening on {self.settings.verified_topic}")

    def on_disconnect(self, client, userdata, disconnect_flags, reason_code, properties=None) -> None:
        if self._stopping:
            return
        print(f"[subscriber] disconnected ({reason_code}); retrying automatically", file=sys.stderr)

    def on_message(self, client, userdata, message) -> None:
        try:
            reading = parse_verified_payload(message.payload)
        except ValueError as exc:
            print(f"[subscriber] ignored malformed message: {exc}", file=sys.stderr)
            return
        print(format_reading(reading))
        if self.csv_path is not None:
            try:
                append_csv(self.csv_path, reading)
            except OSError as exc:
                print(f"[subscriber] could not write CSV: {exc}", file=sys.stderr)

    def run(self) -> int:
        from common.mqtt_client import describe_connect_error

        try:
            self.client.connect(self.settings.mqtt_host, self.settings.mqtt_port, keepalive=60)
        except OSError as exc:
            print(f"[subscriber] {describe_connect_error(exc, self.settings)}", file=sys.stderr)
            return 1
        try:
            self.client.loop_forever()
        except KeyboardInterrupt:
            print("\n[subscriber] stopping (Ctrl+C)")
        finally:
            self._stopping = True
            self.client.disconnect()
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IoTShield verified-telemetry subscriber")
    parser.add_argument("--csv", nargs="?", const="", metavar="FILE",
                        help="also append readings to a CSV (default file: VERIFIED_CSV_FILE)")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(require_secrets=False)
        csv_path = None if args.csv is None else (Path(args.csv) if args.csv else settings.verified_csv_file)
        app = SubscriberApp(settings, csv_path)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - e.g. MQTTDependencyError
        print(f"Cannot start subscriber: {exc}", file=sys.stderr)
        return 2
    print(f"[subscriber] {settings.describe()}")
    print("[subscriber] note: 'verified' = passed the gateway's checks, not a guarantee the system is secure.")
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
