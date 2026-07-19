"""Decode and verify JSON Web Tokens (JWTs) — dependency-free.

A JWT is three base64url-encoded parts joined by dots:

    header . payload . signature

The header and payload are JSON; the signature covers ``header.payload``. This
module decodes those parts and can verify (or forge, for testing) HMAC
signatures — enough to inspect a token and reason about its security without any
third-party library.

Implemented from RFC 7519 (JWT) and RFC 7515 (JWS).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass

# HMAC-based JWS algorithms and the hash each uses. We deliberately implement
# only the symmetric (HS*) family — those are the ones whose secrets can be
# weak, and the ones this tool can verify/crack locally.
HMAC_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


@dataclass
class DecodedToken:
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes  # the exact bytes the signature covers: "header.payload"

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", "")).strip()


def b64url_decode(segment: str) -> bytes:
    """Decode a base64url segment, restoring the stripped ``=`` padding."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def b64url_encode(data: bytes) -> str:
    """Encode bytes as base64url without padding (JWT style)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(token: str) -> DecodedToken:
    """Decode a JWT into its parts. Raises :class:`ValueError` if malformed.

    Decoding does **not** verify the signature — that's deliberate. Inspecting an
    untrusted token means reading it first, then deciding whether to trust it.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT: expected 3 dot-separated segments")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"malformed JWT segment: {exc}") from None

    return DecodedToken(
        header=header,
        payload=payload,
        signature=b64url_decode(sig_b64) if sig_b64 else b"",
        signing_input=f"{header_b64}.{payload_b64}".encode("ascii"),
    )


def sign_hmac(signing_input: bytes, secret: str, alg: str) -> bytes:
    """Compute the HMAC signature for ``signing_input`` (used to verify/forge)."""
    if alg not in HMAC_ALGS:
        raise ValueError(f"unsupported HMAC algorithm: {alg}")
    return hmac.new(secret.encode("utf-8"), signing_input, HMAC_ALGS[alg]).digest()


def verify_hmac(token: DecodedToken, secret: str) -> bool:
    """Return True if ``secret`` produces the token's signature (constant-time)."""
    if token.alg not in HMAC_ALGS:
        return False
    expected = sign_hmac(token.signing_input, secret, token.alg)
    return hmac.compare_digest(expected, token.signature)


def encode_hmac(header: dict, payload: dict, secret: str) -> str:
    """Build a signed JWT (helper for tests and demos)."""
    alg = header.get("alg", "HS256")
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode("ascii")
    sig = sign_hmac(signing_input, secret, alg) if alg in HMAC_ALGS else b""
    return f"{h}.{p}.{b64url_encode(sig)}"
