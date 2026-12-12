"""Centralised configuration for IoTShield.

Every setting comes from an environment variable. For convenience a ``.env``
file in the project root is read first, so each PowerShell window gets the same
configuration without you exporting variables by hand. Real environment
variables always win over the ``.env`` file.

Nothing secret has a default value: the JWT secret and the HMAC key must be
supplied by the project owner (see ``.env.example`` and ``config/generate_env.py``).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MIN_SECRET_LENGTH = 32  # HS256 / HMAC-SHA256 keys should be at least 256 bits
PLACEHOLDER_MARKER = "CHANGE_ME"

DEFAULT_INCOMING_TOPIC = "iotshield/device001/telemetry"
DEFAULT_VERIFIED_TOPIC = "iotshield/device001/verified"
DEFAULT_EVENTS_TOPIC = "iotshield/device001/events"  # gateway decisions (reason codes only) for dashboards


class ConfigError(ValueError):
    """Raised when configuration is missing or unsafe. The message is user-facing."""


def load_env_file(path: Path) -> dict[str, str]:
    """Parse a minimal KEY=VALUE file. Comments and blank lines are ignored."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError(f"{path.name} line {line_number}: expected KEY=VALUE")
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _as_bool(name: str, raw: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


def _as_int(name: str, raw: str, minimum: int, maximum: int) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}, got {value}")
    return value


def _as_float(name: str, raw: str, minimum: float, maximum: float) -> float:
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    """Immutable settings object. Secret fields are hidden from ``repr``."""

    mqtt_host: str
    mqtt_port: int
    mqtt_username: str
    mqtt_password: str = field(repr=False)
    tls_enabled: bool
    tls_ca_cert: str
    tls_client_cert: str
    tls_client_key: str
    incoming_topic: str
    verified_topic: str
    events_topic: str  # empty string disables decision events
    device_id: str
    qos: int
    jwt_secret: str = field(repr=False)
    hmac_key: str = field(repr=False)
    jwt_lifetime_seconds: int
    publish_interval_seconds: float
    gateway_log_file: Path
    results_csv_file: Path
    verified_csv_file: Path
    replay_state_file: str  # empty string means "keep counters in memory only"

    def describe(self) -> str:
        """One-line, secret-free summary that is safe to print."""
        tls = "TLS" if self.tls_enabled else "plain TCP (loopback only)"
        return (
            f"broker={self.mqtt_host}:{self.mqtt_port} ({tls}) "
            f"incoming={self.incoming_topic} verified={self.verified_topic} qos={self.qos}"
        )


def _check_topic(name: str, topic: str) -> None:
    if not topic or any(ch in topic for ch in "+#\x00"):
        raise ConfigError(f"{name} must be a non-empty topic without wildcards (+ or #)")


def _check_secrets(jwt_secret: str, hmac_key: str) -> None:
    for name, value in (("JWT_SECRET", jwt_secret), ("HMAC_KEY", hmac_key)):
        if not value:
            raise ConfigError(
                f"{name} is not set. Copy .env.example to .env and fill it in, "
                "or run: py -m config.generate_env"
            )
        if PLACEHOLDER_MARKER in value:
            raise ConfigError(f"{name} still contains the placeholder text. Generate a real value.")
        if len(value) < MIN_SECRET_LENGTH:
            raise ConfigError(f"{name} must be at least {MIN_SECRET_LENGTH} characters long.")
    if jwt_secret == hmac_key:
        raise ConfigError("JWT_SECRET and HMAC_KEY must be different values.")


def load_settings(
    *,
    require_secrets: bool = True,
    environ: dict[str, str] | None = None,
    env_file: Path | None = None,
) -> Settings:
    """Build :class:`Settings` from the environment (and the optional ``.env`` file).

    ``require_secrets=False`` is for the baseline publisher and the verified
    subscriber, which never touch the signing keys.
    """
    if environ is None:
        file_values = load_env_file(env_file or Path(os.environ.get("ENV_FILE", PROJECT_ROOT / ".env")))
        environ = {**file_values, **os.environ}

    def get(name: str, default: str = "") -> str:
        return environ.get(name, default).strip()

    host = get("MQTT_HOST", "localhost")
    if not host:
        raise ConfigError("MQTT_HOST must not be empty")

    is_local = host.lower() in LOCAL_HOSTS
    tls_enabled = _as_bool("MQTT_TLS_ENABLED", get("MQTT_TLS_ENABLED", "false" if is_local else "true"))
    if not tls_enabled and not is_local:
        # Refuse rather than silently sending credentials and telemetry in clear text.
        raise ConfigError(
            f"MQTT_TLS_ENABLED=false is only allowed for a loopback broker, not {host!r}. "
            "Enable TLS and, if needed, point MQTT_CA_CERT at your broker's CA file."
        )
    default_port = "8883" if tls_enabled else "1883"
    port = _as_int("MQTT_PORT", get("MQTT_PORT", default_port), 1, 65535)

    incoming = get("TOPIC_INCOMING", DEFAULT_INCOMING_TOPIC)
    verified = get("TOPIC_VERIFIED", DEFAULT_VERIFIED_TOPIC)
    _check_topic("TOPIC_INCOMING", incoming)
    _check_topic("TOPIC_VERIFIED", verified)
    if incoming == verified:
        raise ConfigError("TOPIC_INCOMING and TOPIC_VERIFIED must be different topics.")
    events = get("TOPIC_EVENTS", DEFAULT_EVENTS_TOPIC)
    if events:  # empty disables the feature
        _check_topic("TOPIC_EVENTS", events)
        if events in (incoming, verified):
            # Publishing events to the incoming topic would make the gateway process its own output.
            raise ConfigError("TOPIC_EVENTS must differ from TOPIC_INCOMING and TOPIC_VERIFIED.")

    qos = _as_int("MQTT_QOS", get("MQTT_QOS", "1"), 0, 2)
    jwt_secret = get("JWT_SECRET")
    hmac_key = get("HMAC_KEY")
    if require_secrets:
        _check_secrets(jwt_secret, hmac_key)

    def path_setting(name: str, default: str) -> Path:
        path = Path(get(name, default))
        return path if path.is_absolute() else PROJECT_ROOT / path

    return Settings(
        mqtt_host=host,
        mqtt_port=port,
        mqtt_username=get("MQTT_USERNAME"),
        mqtt_password=environ.get("MQTT_PASSWORD", ""),
        tls_enabled=tls_enabled,
        tls_ca_cert=get("MQTT_CA_CERT"),
        tls_client_cert=get("MQTT_CLIENT_CERT"),
        tls_client_key=get("MQTT_CLIENT_KEY"),
        incoming_topic=incoming,
        verified_topic=verified,
        events_topic=events,
        device_id=get("DEVICE_ID", "device001"),
        qos=qos,
        jwt_secret=jwt_secret,
        hmac_key=hmac_key,
        jwt_lifetime_seconds=_as_int("JWT_LIFETIME_SECONDS", get("JWT_LIFETIME_SECONDS", "120"), 1, 3600),
        publish_interval_seconds=_as_float("PUBLISH_INTERVAL_SECONDS", get("PUBLISH_INTERVAL_SECONDS", "2"), 0.1, 3600),
        gateway_log_file=path_setting("GATEWAY_LOG_FILE", "results/gateway.log"),
        results_csv_file=path_setting("RESULTS_CSV_FILE", "results/attack_results.csv"),
        verified_csv_file=path_setting("VERIFIED_CSV_FILE", "results/verified_telemetry.csv"),
        replay_state_file=get("REPLAY_STATE_FILE"),
    )
