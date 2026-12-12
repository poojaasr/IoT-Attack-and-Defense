"""JWT-based device authentication (HS256, short-lived tokens).

A token proves "whoever built this message holds the JWT secret and was issued
a token for THIS device". The ``sub`` claim binds the token to one device id and
the gateway compares it with the ``device_id`` inside the message.

Demonstration caveat: HS256 uses one shared secret, so anyone holding it can mint
tokens for any device. Production systems give each device its own credential
(per-device keys, X.509 client certificates, or asymmetric JWTs).
"""
from __future__ import annotations

from datetime import datetime, timezone

import jwt

ALGORITHM = "HS256"
ISSUER = "iotshield-lab"
AUDIENCE = "iotshield-gateway"
REQUIRED_CLAIMS = ["exp", "iat", "sub", "iss", "aud"]


class JWTValidationError(Exception):
    """Token rejected. ``code`` is a stable reason such as ``jwt.expired_token``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def create_device_token(
    device_id: str,
    secret: str,
    lifetime_seconds: int = 120,
    now: datetime | None = None,
) -> str:
    """Create a signed token for ``device_id`` that expires ``lifetime_seconds`` after ``now``."""
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be a non-empty string")
    if not secret:
        raise ValueError("JWT secret must not be empty")
    if not isinstance(lifetime_seconds, int) or isinstance(lifetime_seconds, bool) or lifetime_seconds <= 0:
        raise ValueError("lifetime_seconds must be a positive integer")
    issued_at = int((now or datetime.now(timezone.utc)).timestamp())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": device_id,
        "iat": issued_at,
        "exp": issued_at + lifetime_seconds,
    }
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def verify_device_token(
    token: object,
    secret: str,
    expected_device_id: str,
    leeway_seconds: int = 0,
) -> dict:
    """Validate signature, expiry, required claims and identity binding.

    Returns the claims on success, otherwise raises :class:`JWTValidationError`.
    Only HS256 is accepted, so ``alg: none`` and algorithm-confusion tokens fail.
    """
    if not secret:
        raise ValueError("JWT secret must not be empty")  # configuration bug, not a bad message
    if not isinstance(token, str) or not token.strip():
        raise JWTValidationError("jwt.missing_token")
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            audience=AUDIENCE,
            issuer=ISSUER,
            leeway=leeway_seconds,
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.ExpiredSignatureError:
        raise JWTValidationError("jwt.expired_token") from None
    except jwt.InvalidSignatureError:
        raise JWTValidationError("jwt.invalid_signature") from None
    except jwt.MissingRequiredClaimError:
        raise JWTValidationError("jwt.missing_claims") from None
    except jwt.InvalidAudienceError:
        raise JWTValidationError("jwt.invalid_audience") from None
    except jwt.InvalidIssuerError:
        raise JWTValidationError("jwt.invalid_issuer") from None
    except (jwt.ImmatureSignatureError, jwt.InvalidIssuedAtError):
        raise JWTValidationError("jwt.invalid_time_claims") from None
    except jwt.InvalidAlgorithmError:
        raise JWTValidationError("jwt.invalid_algorithm") from None
    except jwt.InvalidTokenError:  # DecodeError and anything else malformed
        raise JWTValidationError("jwt.malformed_token") from None

    if claims.get("sub") != expected_device_id:
        raise JWTValidationError("jwt.device_mismatch")
    return claims
