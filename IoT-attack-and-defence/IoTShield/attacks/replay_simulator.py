"""C. Replay simulation: resubmit captured or stale messages and expect the counter check to refuse them.

Local, in-process only (see lab_common).
"""
from __future__ import annotations

from datetime import timedelta

from attacks.lab_common import LabFixtures, Scenario
from security.decision_log import ACCEPT, REJECT
from security.telemetry import utc_now

TYPE = "replay"


def build_scenarios(fx: LabFixtures) -> list[Scenario]:
    enc = fx.encode
    scenarios: list[Scenario] = []

    original = fx.signed_message()
    scenarios.append(Scenario("RP-01", TYPE, enc(original), ACCEPT, "",
                              "Baseline for the replay tests: a fresh, valid message is accepted."))
    scenarios.append(Scenario("RP-02", TYPE, enc(original), REJECT, "replay.duplicate_counter",
                              "Replay protection: the exact same message (valid JWT and HMAC) is refused "
                              "because its counter was already accepted."))

    skipped = fx.next_counter()  # allocated now, delivered late below
    newer = fx.signed_message()
    scenarios.append(Scenario("RP-03", TYPE, enc(newer), ACCEPT, "",
                              "A newer message is accepted and moves the stored counter forward."))
    late = fx.signed_message(skipped)
    scenarios.append(Scenario("RP-04", TYPE, enc(late), REJECT, "replay.counter_out_of_order",
                              "Replay protection: a validly signed message with an OLDER counter is refused."))

    scenarios.append(Scenario(
        "RP-05", TYPE, enc(fx.signed_message(now=utc_now() - timedelta(seconds=600), lifetime=60)),
        REJECT, "jwt.expired_token",
        "Second line of defence: a captured message replayed after its token lifetime is refused by JWT expiry."))

    bad_counters = [
        ("RP-06", "7", "a text counter"),
        ("RP-07", True, "a Boolean counter (bool is an int in Python, so it is rejected explicitly)"),
        ("RP-08", 5.0, "a floating-point counter"),
        ("RP-09", 0, "a counter below the minimum of 1"),
        ("RP-10", -3, "a negative counter"),
    ]
    for test_id, value, label in bad_counters:
        reason = "replay.invalid_counter_type" if not isinstance(value, int) or isinstance(value, bool) \
            else "replay.invalid_counter_value"
        scenarios.append(Scenario(test_id, TYPE, enc(fx.signed_message(value)), REJECT, reason,
                                  f"Counter validation: {label} is refused even though it is correctly signed."))
    return scenarios
