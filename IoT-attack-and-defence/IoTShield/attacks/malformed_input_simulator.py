"""D. Malformed-input simulation: junk, oversized and out-of-range payloads.

Not one of the three attack types in the brief, but input validation is the gateway's first
control, so it gets its own scenarios. Local, in-process only (see lab_common).
"""
from __future__ import annotations

import json

from attacks.lab_common import LabFixtures, Scenario
from security.decision_log import REJECT
from security.telemetry import MAX_PAYLOAD_BYTES, make_baseline_message

TYPE = "malformed_input"


def build_scenarios(fx: LabFixtures) -> list[Scenario]:
    def good() -> dict:
        return make_baseline_message(fx.device_id, 25.4, 61.5, fx.next_counter())

    def case(test_id: str, payload: bytes, reason: str, explanation: str) -> Scenario:
        return Scenario(test_id, TYPE, payload, REJECT, reason, explanation)

    missing = good()
    del missing["temperature"]
    wrong_type = good()
    wrong_type["temperature"] = "25.4"
    huge = good()
    huge["temperature"] = 1e9
    injected = good()
    injected["device_id"] = "device001\nFAKE LOG LINE"
    padded = good()
    padded["note"] = "x" * (MAX_PAYLOAD_BYTES + 10)
    nan_text = json.dumps(good()).replace("25.4", "NaN").encode()

    return [
        case("MF-01", b"this is not json{", "schema.invalid_json", "Parsing: non-JSON bytes are refused."),
        case("MF-02", b"\xff\xfe\x00bad", "schema.invalid_encoding", "Decoding: invalid UTF-8 is refused."),
        case("MF-03", b"[1, 2, 3]", "schema.not_json_object", "Structure: JSON that is not an object is refused."),
        case("MF-04", json.dumps(missing).encode(), "schema.missing_fields",
             "Schema: a message missing a required field is refused."),
        case("MF-05", json.dumps(wrong_type).encode(), "schema.invalid_field_type",
             "Schema: a sensor value of the wrong type is refused."),
        case("MF-06", nan_text, "schema.invalid_json",
             "Parsing: the non-standard NaN literal is refused instead of becoming a float."),
        case("MF-07", json.dumps(huge).encode(), "schema.value_out_of_range",
             "Range check: an implausible sensor value is refused."),
        case("MF-08", json.dumps(padded).encode(), "schema.payload_too_large",
             "Size limit: an oversized payload is refused before parsing."),
        case("MF-09", json.dumps(injected).encode(), "schema.invalid_device_id",
             "Input hygiene: a device id with a newline (log-injection attempt) is refused."),
        case("MF-10", b"", "schema.invalid_json", "Parsing: an empty payload is refused."),
    ]
