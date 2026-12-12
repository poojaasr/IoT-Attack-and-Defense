"""Telemetry schema, validation and message builders shared by every component.

Having ONE definition of the message layout keeps the publishers, the gateway
and the lab simulators from drifting apart.
"""
from __future__ import annotations

import json
import math
import random
import re
from datetime import datetime, timezone

from security.hmac_security import sign_message
from security.jwt_security import create_device_token

DEVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SENSOR_FIELDS = ("device_id", "temperature", "humidity", "counter", "timestamp")
SECURITY_FIELDS = ("jwt", "hmac")
ALLOWED_FIELDS = frozenset(SENSOR_FIELDS + SECURITY_FIELDS)

TEMPERATURE_RANGE = (-50.0, 150.0)  # degrees Celsius, plausible sensor range
HUMIDITY_RANGE = (0.0, 100.0)  # percent relative humidity
MAX_PAYLOAD_BYTES = 4096
MAX_JWT_CHARS = 2048
MAX_HMAC_CHARS = 128


class SchemaError(ValueError):
    """The message does not match the telemetry schema. ``code`` is a stable reason string."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(moment: datetime | None = None) -> str:
    """ISO 8601 UTC timestamp with whole seconds, e.g. 2026-11-01T09:00:00+00:00."""
    return (moment or utc_now()).astimezone(timezone.utc).replace(microsecond=0).isoformat()


def is_number(value: object) -> bool:
    """True for int/float but NOT bool (bool is an int subclass in Python)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def safe_text(value: object, limit: int = 80) -> str:
    """Make untrusted text safe for log files and CSV: strip control chars, cap length."""
    text = re.sub(r"[^A-Za-z0-9_.:@+\- /]", "?", str(value))
    return text[:limit]


def parse_timestamp(value: object) -> datetime:
    """Parse an ISO 8601 timestamp that must carry a zero UTC offset."""
    if not isinstance(value, str):
        raise SchemaError("schema.invalid_field_type", "timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise SchemaError("schema.invalid_timestamp", "not ISO 8601") from None
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(None):
        raise SchemaError("schema.invalid_timestamp", "must be UTC")
    return parsed


def validate_telemetry_fields(message: dict) -> None:
    """Check field names, types and ranges. Raises :class:`SchemaError`.

    The counter's type is deliberately NOT checked here: that is the replay
    component's job and runs after authentication (see security_gateway).
    ``jwt`` and ``hmac`` presence is checked by their own components too.
    """
    unexpected = sorted(set(message) - ALLOWED_FIELDS)
    if unexpected:
        raise SchemaError("schema.unexpected_fields", ",".join(safe_text(n, 40) for n in unexpected[:5]))
    missing = [name for name in SENSOR_FIELDS if name not in message]
    if missing:
        raise SchemaError("schema.missing_fields", ",".join(missing))

    device_id = message["device_id"]
    if not isinstance(device_id, str):
        raise SchemaError("schema.invalid_field_type", "device_id")
    if not DEVICE_ID_PATTERN.match(device_id):
        raise SchemaError("schema.invalid_device_id", "allowed: letters, digits, _ and -")

    for name, (low, high) in (("temperature", TEMPERATURE_RANGE), ("humidity", HUMIDITY_RANGE)):
        value = message[name]
        if not is_number(value):
            raise SchemaError("schema.invalid_field_type", name)
        if not math.isfinite(value):
            raise SchemaError("schema.invalid_field_value", name)
        if not low <= value <= high:
            raise SchemaError("schema.value_out_of_range", name)

    parse_timestamp(message["timestamp"])

    for name, limit in (("jwt", MAX_JWT_CHARS), ("hmac", MAX_HMAC_CHARS)):
        if name in message:
            if not isinstance(message[name], str):
                raise SchemaError("schema.invalid_field_type", name)
            if len(message[name]) > limit:
                raise SchemaError("schema.invalid_field_value", f"{name} too long")


def generate_reading(rng: random.Random | None = None) -> tuple[float, float]:
    """Simulated (temperature C, humidity %) reading."""
    rng = rng or random
    return round(rng.uniform(20.0, 32.0), 1), round(rng.uniform(40.0, 80.0), 1)


def make_baseline_message(
    device_id: str, temperature: float, humidity: float, counter: int, now: datetime | None = None
) -> dict:
    """Telemetry with NO application-layer protection (the baseline)."""
    return {
        "device_id": device_id,
        "temperature": temperature,
        "humidity": humidity,
        "counter": counter,
        "timestamp": iso_utc(now),
    }


def make_protected_message(
    device_id: str,
    temperature: float,
    humidity: float,
    counter: object,
    *,
    jwt_secret: str,
    hmac_key: str,
    token_lifetime_seconds: int,
    now: datetime | None = None,
) -> dict:
    """Telemetry with a device JWT and an HMAC-SHA256 over every other field."""
    message = make_baseline_message(device_id, temperature, humidity, counter, now)  # type: ignore[arg-type]
    message["jwt"] = create_device_token(device_id, jwt_secret, token_lifetime_seconds, now=now)
    return sign_message(message, hmac_key)


def encode_message(message: dict) -> bytes:
    """Wire encoding (compact JSON). The *signing* form is hmac_security.canonicalize."""
    return json.dumps(message, separators=(",", ":"), allow_nan=False).encode("utf-8")
