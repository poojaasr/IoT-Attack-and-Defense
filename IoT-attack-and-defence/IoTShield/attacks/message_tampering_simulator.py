"""B. Message-tampering simulation: modify a signed message and expect integrity checks to fail.

Local, in-process only (see lab_common). The last scenario re-sends the ORIGINAL message and
must be accepted: that proves the rejected tampered copies did not advance the replay counter.
"""
from __future__ import annotations

from datetime import timedelta

from attacks.lab_common import LabFixtures, Scenario
from security.decision_log import ACCEPT, REJECT
from security.telemetry import utc_now

TYPE = "tampering"


def build_scenarios(fx: LabFixtures) -> list[Scenario]:
    enc = fx.encode
    base = fx.signed_message(temperature=24.0, humidity=55.0)
    scenarios: list[Scenario] = []

    def tampered(test_id: str, reason: str, explanation: str, **changes) -> None:
        scenarios.append(Scenario(test_id, TYPE, enc({**base, **changes}), REJECT, reason, explanation))

    tampered("TM-01", "hmac.invalid_signature",
             "Integrity: changing the temperature after signing invalidates the HMAC.", temperature=45.0)
    tampered("TM-02", "hmac.invalid_signature",
             "Integrity: changing the humidity after signing invalidates the HMAC.", humidity=5.0)
    tampered("TM-03", "hmac.invalid_signature",
             "Integrity: raising the counter (to desynchronise the gateway) invalidates the HMAC.",
             counter=base["counter"] + 100)
    tampered("TM-04", "hmac.invalid_signature",
             "Integrity: changing the timestamp invalidates the HMAC.", timestamp="2030-01-01T00:00:00+00:00")
    tampered("TM-05", "jwt.device_mismatch",
             "Defence in depth: re-labelling the message as device002 is caught by the JWT identity "
             "binding before the HMAC is even checked.", device_id="device002")

    older_token = fx.signed_message(now=utc_now() - timedelta(seconds=30))["jwt"]
    tampered("TM-06", "hmac.invalid_signature",
             "The HMAC covers the JWT: swapping in another valid token for the same device is detected.",
             jwt=older_token)

    flipped = ("0" if base["hmac"][0] != "0" else "1") + base["hmac"][1:]
    tampered("TM-07", "hmac.invalid_signature",
             "Integrity: a single altered character in the signature is refused.", hmac=flipped)
    tampered("TM-08", "schema.unexpected_fields",
             "Strict schema: an injected extra field is refused (and would also break the HMAC).",
             firmware="malicious-1.0")

    scenarios.append(Scenario(
        "TM-09", TYPE, enc(base), ACCEPT, "",
        "State safety: the untouched original is still accepted, proving that rejected tampered copies "
        "never advanced the counter."))
    return scenarios
