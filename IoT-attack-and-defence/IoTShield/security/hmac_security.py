"""HMAC-SHA256 message integrity.

The signature covers EVERY field of the message except ``hmac`` itself:
device identity, sensor values, counter, timestamp and the JWT. Changing any of
them breaks verification. Publisher, gateway and simulators all call
:func:`canonicalize`, so there is exactly one serialisation rule.

A valid HMAC proves the message was not modified and was built by a holder of
the key. It does NOT prove freshness - a recorded message keeps a valid HMAC
forever. Freshness is the job of replay_protection.py.
"""
from __future__ import annotations

import hashlib
import hmac as hmac_lib
import json
from typing import Mapping

HMAC_FIELD = "hmac"


class HMACValidationError(Exception):
    """Signature rejected. ``code`` is a stable reason such as ``hmac.invalid_signature``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def canonicalize(message: Mapping) -> bytes:
    """Deterministic bytes to sign: JSON, sorted keys, no spaces, ASCII-escaped.

    Raises ValueError/TypeError for values JSON cannot represent (e.g. NaN).
    """
    body = {key: value for key, value in message.items() if key != HMAC_FIELD}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def generate_hmac(message: Mapping, key: str) -> str:
    """Hex HMAC-SHA256 of the canonical message."""
    if not key:
        raise ValueError("HMAC key must not be empty")
    return hmac_lib.new(key.encode("utf-8"), canonicalize(message), hashlib.sha256).hexdigest()


def sign_message(message: Mapping, key: str) -> dict:
    """Return a copy of ``message`` with a fresh ``hmac`` field."""
    signed = {k: v for k, v in message.items() if k != HMAC_FIELD}
    signed[HMAC_FIELD] = generate_hmac(signed, key)
    return signed


def verify_hmac(message: Mapping, key: str) -> None:
    """Raise :class:`HMACValidationError` unless the supplied digest matches."""
    supplied = message.get(HMAC_FIELD)
    if supplied is None or supplied == "":
        raise HMACValidationError("hmac.missing_hmac")
    if not isinstance(supplied, str):
        raise HMACValidationError("hmac.malformed_signature")
    try:
        expected = generate_hmac(message, key)
    except (TypeError, ValueError):
        raise HMACValidationError("hmac.uncanonicalizable_message") from None
    # Constant-time comparison; encode so non-ASCII input cannot raise TypeError.
    if not hmac_lib.compare_digest(expected.encode("ascii"), supplied.encode("utf-8", "replace")):
        raise HMACValidationError("hmac.invalid_signature")
