"""HMAC-SHA256 integrity: valid, modified, missing, and canonicalisation behaviour."""
from __future__ import annotations

import pytest

from security.hmac_security import (
    HMACValidationError, canonicalize, generate_hmac, sign_message, verify_hmac,
)

KEY = "k" * 40
BASE = {
    "device_id": "device001", "temperature": 25.4, "humidity": 61.5, "counter": 1,
    "timestamp": "2026-11-01T09:00:00+00:00", "jwt": "header.payload.signature",
}


def _reason(message, key=KEY) -> str:
    with pytest.raises(HMACValidationError) as info:
        verify_hmac(message, key)
    return info.value.code


def test_valid_hmac_is_accepted():
    verify_hmac(sign_message(BASE, KEY), KEY)  # must not raise


@pytest.mark.parametrize("field,new_value", [
    ("device_id", "device002"),
    ("temperature", 99.9),
    ("humidity", 1.0),
    ("counter", 2),
    ("timestamp", "2030-01-01T00:00:00+00:00"),
    ("jwt", "other.token.value"),
])
def test_changing_any_signed_field_is_rejected(field, new_value):
    signed = sign_message(BASE, KEY)
    signed[field] = new_value
    assert _reason(signed) == "hmac.invalid_signature"


def test_adding_a_field_after_signing_is_rejected():
    signed = sign_message(BASE, KEY)
    signed["extra"] = "x"
    assert _reason(signed) == "hmac.invalid_signature"


def test_removing_a_field_after_signing_is_rejected():
    signed = sign_message(BASE, KEY)
    del signed["humidity"]
    assert _reason(signed) == "hmac.invalid_signature"


@pytest.mark.parametrize("missing", [None, ""])
def test_missing_hmac_is_rejected(missing):
    message = dict(BASE)
    if missing is not None:
        message["hmac"] = missing
    assert _reason(message) == "hmac.missing_hmac"


@pytest.mark.parametrize("value", [123, ["x"], {"a": 1}, True])
def test_non_string_signature_is_rejected(value):
    assert _reason({**BASE, "hmac": value}) == "hmac.malformed_signature"


def test_signature_from_another_key_is_rejected():
    assert _reason(sign_message(BASE, "z" * 40)) == "hmac.invalid_signature"


def test_non_ascii_signature_does_not_crash():
    assert _reason({**BASE, "hmac": "é" * 64}) == "hmac.invalid_signature"


def test_canonical_form_is_independent_of_key_order_and_excludes_hmac():
    reordered = dict(reversed(list(BASE.items())))
    assert canonicalize(BASE) == canonicalize(reordered)
    assert canonicalize({**BASE, "hmac": "anything"}) == canonicalize(BASE)
    assert b"hmac" not in canonicalize({**BASE, "hmac": "anything"})


def test_canonical_form_is_compact_sorted_json():
    assert canonicalize({"b": 1, "a": "é"}) == b'{"a":"\\u00e9","b":1}'


def test_signature_is_hex_sha256_and_deterministic():
    digest = generate_hmac(BASE, KEY)
    assert len(digest) == 64 and int(digest, 16) >= 0
    assert digest == generate_hmac(BASE, KEY)


def test_nan_cannot_be_signed_or_verified():
    bad = {**BASE, "temperature": float("nan")}
    with pytest.raises(ValueError):
        generate_hmac(bad, KEY)
    assert _reason({**bad, "hmac": "0" * 64}) == "hmac.uncanonicalizable_message"


def test_empty_key_is_refused():
    with pytest.raises(ValueError):
        generate_hmac(BASE, "")


def test_valid_hmac_does_not_imply_freshness():
    """The same signed message verifies again later: freshness is replay_protection's job."""
    signed = sign_message(BASE, KEY)
    verify_hmac(signed, KEY)
    verify_hmac(signed, KEY)
