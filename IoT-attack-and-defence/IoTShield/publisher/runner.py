"""Shared publish loop used by both publishers (connection, QoS confirmation, shutdown)."""
from __future__ import annotations

import ssl
import sys
import threading
import time
from typing import Callable

from common.mqtt_client import MQTT_ERR_SUCCESS, create_client, describe_connect_error, reason_failed
from config.settings import Settings


def run_publisher(
    *,
    settings: Settings,
    role: str,
    build_payload: Callable[[int], bytes],
    first_counter: Callable[[], int],
    count: int,
    interval: float,
    qos: int,
    describe: Callable[[int], str],
) -> int:
    """Publish ``count`` messages (0 = until Ctrl+C). Returns a process exit code."""
    client = create_client(settings, role)
    connected = threading.Event()
    refusal: list[str] = []
    confirmed: set[int] = set()

    def on_connect(client, userdata, flags, reason_code, properties=None):
        if reason_failed(reason_code):
            refusal.append(str(reason_code))
        connected.set()

    def on_publish(client, userdata, mid, reason_code=None, properties=None):
        confirmed.add(mid)

    client.on_connect = on_connect
    client.on_publish = on_publish

    try:
        client.connect(settings.mqtt_host, settings.mqtt_port, keepalive=60)
    except OSError as exc:  # includes ssl.SSLError / ConnectionRefusedError
        print(f"[{role}] ERROR: {describe_connect_error(exc, settings)}", file=sys.stderr)
        return 1

    client.loop_start()
    try:
        if not connected.wait(timeout=10):
            print(f"[{role}] ERROR: no CONNACK from broker within 10 s.", file=sys.stderr)
            return 1
        if refusal:
            print(f"[{role}] ERROR: broker refused the connection ({refusal[0]}). "
                  "Check MQTT_USERNAME / MQTT_PASSWORD.", file=sys.stderr)
            return 1

        sent = 0
        while count == 0 or sent < count:
            counter = first_counter()
            payload = build_payload(counter)
            info = client.publish(settings.incoming_topic, payload, qos=qos, retain=False)
            if info.rc != MQTT_ERR_SUCCESS:
                print(f"[{role}] ERROR: publish failed (rc={info.rc}).", file=sys.stderr)
                return 1
            if qos > 0:
                try:
                    info.wait_for_publish(timeout=10)
                except (ValueError, RuntimeError) as exc:
                    print(f"[{role}] ERROR: publish not confirmed: {exc}", file=sys.stderr)
                    return 1
                status = "confirmed by broker" if info.is_published() else "NOT confirmed (timeout)"
            else:
                status = "sent (QoS 0, no confirmation)"
            print(f"[{role}] {describe(counter)} qos={qos} {status}")
            sent += 1
            if count == 0 or sent < count:
                time.sleep(interval)
        return 0
    except KeyboardInterrupt:
        print(f"\n[{role}] stopped by user (Ctrl+C)")
        return 0
    finally:
        client.loop_stop()
        client.disconnect()
