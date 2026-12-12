"""A. Spoofing simulation: messages with missing, forged or mis-bound device authentication.

Local, in-process only (see lab_common). Each scenario is a payload the gateway must reject.
"""
from __future__ import annotations

import jwt as pyjwt

from attacks.lab_common import LabFixtures, Scenario
from security.decision_log import REJECT
from security.hmac_security import sign_message
from security.jwt_security import AUDIENCE, ISSUER, create_device_token
from security.telemetry import make_baseline_message, make_protected_message, utc_now
from datetime import timedelta

TYPE = "spoofing"


def build_scenarios(fx: LabFixtures) -> list[Scenario]:
    enc = fx.encode
    scenarios: list[Scenario] = []

    def add(test_id: str, message: dict, reason: str, explanation: str) -> None:
        scenarios.append(Scenario(test_id, TYPE, enc(message), REJECT, reason, explanation))

    add("SP-01", make_baseline_message(fx.device_id, 25.4, 61.5, fx.next_counter()),
        "jwt.missing_token",
        "JWT authentication: a message with no device token is refused.")

    forged = make_protected_message(
        fx.device_id, 25.4, 61.5, fx.next_counter(),
        jwt_secret=fx.attacker_jwt_secret, hmac_key=fx.attacker_hmac_key,
        token_lifetime_seconds=fx.token_lifetime)
    add("SP-02", forged, "jwt.invalid_signature",
        "JWT signature: a token signed with a key the gateway does not trust is refused.")

    other_device_token = create_device_token("device002", fx.jwt_secret, fx.token_lifetime)
    mismatched = fx.signed_message()
    mismatched["jwt"] = other_device_token
    add("SP-03", sign_message(mismatched, fx.hmac_key), "jwt.device_mismatch",
        "Identity binding: a genuine token issued to device002 cannot be used to speak as device001, "
        "even though the HMAC is valid.")

    add("SP-04", fx.signed_message(now=utc_now() - timedelta(seconds=600), lifetime=60),
        "jwt.expired_token",
        "Token expiry: a correctly signed token past its exp time is refused.")

    garbled = fx.signed_message()
    garbled["jwt"] = "not.a.jwt"
    add("SP-05", sign_message(garbled, fx.hmac_key), "jwt.malformed_token",
        "Token parsing: a malformed token string is refused without crashing the gateway.")

    unsigned = fx.signed_message()
    del unsigned["hmac"]
    add("SP-06", unsigned, "hmac.missing_hmac",
        "HMAC presence: a valid token alone is not enough; the integrity signature is mandatory.")

    wrong_hmac = fx.signed_message()
    add("SP-07", sign_message(wrong_hmac, fx.attacker_hmac_key), "hmac.invalid_signature",
        "HMAC key: a signature made with the wrong key is refused even when the JWT is valid.")

    unsecured_claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": fx.device_id,
                        "iat": int(utc_now().timestamp()), "exp": int(utc_now().timestamp()) + 120}
    none_alg = fx.signed_message()
    none_alg["jwt"] = pyjwt.encode(unsecured_claims, key=None, algorithm="none")
    add("SP-08", sign_message(none_alg, fx.hmac_key), "jwt.invalid_algorithm",
        "Algorithm pinning: an unsigned token (alg=none) is refused; only HS256 is accepted.")
    return scenarios
