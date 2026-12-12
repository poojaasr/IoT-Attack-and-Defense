"""Shared helpers for the controlled lab simulations.

SAFETY: nothing in ``attacks/`` opens a network connection. Scenarios are byte
payloads fed straight into an in-process :class:`SecurityGateway`, using throw-away
random keys generated for each run. They cannot reach a real broker or device.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime

from security.decision_log import ACCEPT, REJECT
from security.telemetry import encode_message, is_number, make_protected_message


@dataclass(frozen=True)
class Scenario:
    """One lab test case."""

    test_id: str
    attack_type: str
    payload: bytes
    expected_decision: str
    expected_reason: str  # "" for ACCEPT
    control_tested: str  # plain-language explanation of the security control being exercised


class LabFixtures:
    """Throw-away keys, a counter source and message builders for one lab run."""

    def __init__(self, device_id: str = "device001", token_lifetime: int = 120) -> None:
        self.device_id = device_id
        self.token_lifetime = token_lifetime
        self.jwt_secret = secrets.token_hex(32)
        self.hmac_key = secrets.token_hex(32)
        # What an outsider would have to guess: wrong keys.
        self.attacker_jwt_secret = secrets.token_hex(32)
        self.attacker_hmac_key = secrets.token_hex(32)
        self._counter = 0

    def next_counter(self) -> int:
        self._counter += 1
        return self._counter

    def signed_message(
        self,
        counter: object = None,
        *,
        temperature: float = 25.4,
        humidity: float = 61.5,
        now: datetime | None = None,
        device_id: str | None = None,
        lifetime: int | None = None,
    ) -> dict:
        """A correctly authenticated and signed message (pass ``counter`` to override)."""
        value = self.next_counter() if counter is None else counter
        return make_protected_message(
            device_id or self.device_id,
            temperature,
            humidity,
            value,
            jwt_secret=self.jwt_secret,
            hmac_key=self.hmac_key,
            token_lifetime_seconds=lifetime or self.token_lifetime,
            now=now,
        )

    @staticmethod
    def encode(message: dict) -> bytes:
        return encode_message(message)


class UnprotectedReceiver:
    """MODEL of a consumer with no application-layer security (the baseline).

    It accepts any JSON object with numeric temperature and humidity - which is what a
    typical unprotected subscriber does. This is a simulation used for comparison
    inside the lab; it is not a measurement of any real system.
    """

    def process(self, payload: bytes) -> tuple[str, str, object, object]:
        """Return (decision, reason, device_id, counter)."""
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return REJECT, "baseline.unparseable", None, None
        if not isinstance(data, dict):
            return REJECT, "baseline.unparseable", None, None
        device_id, counter = data.get("device_id"), data.get("counter")
        if is_number(data.get("temperature")) and is_number(data.get("humidity")):
            return ACCEPT, "", device_id, counter
        return REJECT, "baseline.missing_sensor_values", device_id, counter
