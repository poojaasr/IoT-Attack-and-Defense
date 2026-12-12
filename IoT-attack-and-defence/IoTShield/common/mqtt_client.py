"""The only place that talks to Paho directly: builds a configured MQTT client.

Paho is imported lazily so the security logic and the test-suite run even on a
machine where paho-mqtt is not installed. Requires paho-mqtt 2.x (callback API
version 2).
"""
from __future__ import annotations

import ssl
import uuid

from config.settings import Settings

MQTT_ERR_SUCCESS = 0  # paho.mqtt.client.MQTT_ERR_SUCCESS


class MQTTDependencyError(RuntimeError):
    """paho-mqtt is missing or too old."""


def reason_failed(reason_code) -> bool:
    """True if a paho-2 ReasonCode (or a plain int) signals failure."""
    flag = getattr(reason_code, "is_failure", None)
    if flag is not None:
        return bool(flag)
    return reason_code != 0


def create_client(settings: Settings, role: str):
    """Return a paho client configured from settings (auth + verified TLS)."""
    try:
        import paho.mqtt.client as mqtt
    except ImportError as exc:  # pragma: no cover - depends on the machine
        raise MQTTDependencyError(
            "paho-mqtt is not installed. Run: py -m pip install -r requirements.txt"
        ) from exc
    if not hasattr(mqtt, "CallbackAPIVersion"):  # pragma: no cover
        raise MQTTDependencyError("paho-mqtt 2.x is required (pip install 'paho-mqtt>=2.0,<3').")

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"iotshield-{role}-{uuid.uuid4().hex[:8]}",
        protocol=mqtt.MQTTv311,
    )
    if settings.mqtt_username:
        client.username_pw_set(settings.mqtt_username, settings.mqtt_password)
    if settings.tls_enabled:
        # Certificate AND hostname verification stay on. We never call
        # tls_insecure_set(True) and never use CERT_NONE.
        client.tls_set(
            ca_certs=settings.tls_ca_cert or None,
            certfile=settings.tls_client_cert or None,
            keyfile=settings.tls_client_key or None,
            cert_reqs=ssl.CERT_REQUIRED,
        )
    client.reconnect_delay_set(min_delay=1, max_delay=30)
    return client


def describe_connect_error(exc: BaseException, settings: Settings) -> str:
    """Turn a connection exception into an actionable message (no secrets)."""
    where = f"{settings.mqtt_host}:{settings.mqtt_port}"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return (
            f"TLS certificate verification failed for {where}: {exc.verify_message}. "
            "Point MQTT_CA_CERT at the CA that signed the broker certificate and make sure "
            "the certificate name matches MQTT_HOST. Do not disable verification."
        )
    if isinstance(exc, ssl.SSLError):
        return f"TLS handshake with {where} failed: {exc}. Check that the broker port speaks TLS."
    if isinstance(exc, ConnectionRefusedError):
        return f"Connection refused by {where}. Is the broker running on that port?"
    return f"Cannot reach broker {where}: {exc}"
