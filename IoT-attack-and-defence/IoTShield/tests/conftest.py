"""Shared pytest fixtures. Everything is deterministic and needs no broker or network."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

import pytest

from security.decision_log import DecisionLogger
from security.security_gateway import SecurityGateway
from security.telemetry import encode_message, make_protected_message

DEVICE = "device001"
FIXED_NOW = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)


@pytest.fixture()
def keys() -> dict[str, str]:
    """Fresh, distinct throw-away keys for every test."""
    return {"jwt": secrets.token_hex(32), "hmac": secrets.token_hex(32)}


@pytest.fixture()
def make_message(keys):
    """Factory: correctly protected telemetry. Override any field via keyword arguments."""

    def _make(counter: object = 1, device_id: str = DEVICE, now: datetime | None = None,
              lifetime: int = 120, temperature: float = 25.4, humidity: float = 61.5) -> dict:
        return make_protected_message(
            device_id, temperature, humidity, counter,
            jwt_secret=keys["jwt"], hmac_key=keys["hmac"],
            token_lifetime_seconds=lifetime, now=now,
        )

    return _make


@pytest.fixture()
def encode():
    return encode_message


@pytest.fixture()
def forwarded() -> list[tuple[str, str]]:
    """Everything the gateway published to the 'verified' topic."""
    return []


@pytest.fixture()
def logger(tmp_path) -> DecisionLogger:
    return DecisionLogger(tmp_path / "gateway.log", tmp_path / "results.csv")


@pytest.fixture()
def gateway(keys, forwarded, logger) -> SecurityGateway:
    return SecurityGateway(
        jwt_secret=keys["jwt"], hmac_key=keys["hmac"],
        verified_topic="iotshield/test/verified",
        publish_fn=lambda topic, payload: forwarded.append((topic, payload)),
        logger=logger,
    )
