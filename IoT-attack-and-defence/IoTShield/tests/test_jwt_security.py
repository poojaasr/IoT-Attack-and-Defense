"""JWT authentication: valid, expired, bad signature, wrong device, and malformed tokens."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt as pyjwt
import pytest

from security.jwt_security import (
    AUDIENCE, ISSUER, JWTValidationError, create_device_token, verify_device_token,
)

SECRET = "s" * 40
DEVICE = "device001"


def _reason(token, secret=SECRET, device=DEVICE) -> str:
    with pytest.raises(JWTValidationError) as info:
        verify_device_token(token, secret, device)
    return info.value.code


def test_valid_token_is_accepted():
    claims = verify_device_token(create_device_token(DEVICE, SECRET, 60), SECRET, DEVICE)
    assert claims["sub"] == DEVICE and claims["iss"] == ISSUER and claims["aud"] == AUDIENCE


def test_expired_token_is_rejected():
    past = datetime.now(timezone.utc) - timedelta(seconds=300)
    assert _reason(create_device_token(DEVICE, SECRET, 60, now=past)) == "jwt.expired_token"


def test_token_signed_with_wrong_secret_is_rejected():
    assert _reason(create_device_token(DEVICE, "x" * 40, 60)) == "jwt.invalid_signature"


def test_token_for_another_device_is_rejected():
    token = create_device_token("device002", SECRET, 60)
    assert _reason(token) == "jwt.device_mismatch"


@pytest.mark.parametrize("token", [None, "", "   ", 123, ["a"], {"a": 1}])
def test_missing_or_non_string_token_is_rejected(token):
    assert _reason(token) == "jwt.missing_token"


@pytest.mark.parametrize("token", ["not.a.jwt", "abc", "a.b.c", "....", "\x00\x01"])
def test_malformed_token_is_rejected(token):
    assert _reason(token) == "jwt.malformed_token"


def test_alg_none_token_is_rejected():
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": DEVICE, "iat": now, "exp": now + 60}
    assert _reason(pyjwt.encode(claims, key=None, algorithm="none")) == "jwt.invalid_algorithm"


def test_other_hmac_algorithm_is_rejected():
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": DEVICE, "iat": now, "exp": now + 60}
    assert _reason(pyjwt.encode(claims, SECRET * 2, algorithm="HS512"), secret=SECRET * 2) == "jwt.invalid_algorithm"


@pytest.mark.parametrize("missing", ["exp", "sub", "iat", "iss", "aud"])
def test_token_missing_a_required_claim_is_rejected(missing):
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": DEVICE, "iat": now, "exp": now + 60}
    del claims[missing]
    assert _reason(pyjwt.encode(claims, SECRET, algorithm="HS256")) == "jwt.missing_claims"


def test_wrong_issuer_and_audience_are_rejected():
    now = int(datetime.now(timezone.utc).timestamp())
    base = {"sub": DEVICE, "iat": now, "exp": now + 60}
    bad_iss = pyjwt.encode({**base, "iss": "evil", "aud": AUDIENCE}, SECRET, algorithm="HS256")
    bad_aud = pyjwt.encode({**base, "iss": ISSUER, "aud": "other"}, SECRET, algorithm="HS256")
    assert _reason(bad_iss) == "jwt.invalid_issuer"
    assert _reason(bad_aud) == "jwt.invalid_audience"


def test_token_lifetime_is_configurable():
    claims = verify_device_token(create_device_token(DEVICE, SECRET, 5), SECRET, DEVICE)
    assert claims["exp"] - claims["iat"] == 5


@pytest.mark.parametrize("lifetime", [0, -1, True, 1.5, "60"])
def test_invalid_lifetime_is_refused(lifetime):
    with pytest.raises(ValueError):
        create_device_token(DEVICE, SECRET, lifetime)


def test_empty_secret_is_a_configuration_error_not_a_bad_message():
    with pytest.raises(ValueError):
        create_device_token(DEVICE, "", 60)
    with pytest.raises(ValueError):
        verify_device_token("a.b.c", "", DEVICE)
