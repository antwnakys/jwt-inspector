"""Brute-force the HMAC secret of a JWT against a wordlist.

If a token is signed with HS256/384/512 using a weak or default secret, the
signature can be cracked *offline*: for each candidate secret, recompute the
HMAC over ``header.payload`` and check whether it matches the token's signature.
No requests to the server are needed — which is exactly why weak JWT secrets are
so dangerous, and why this makes a good teaching demo.

Only symmetric (HS*) tokens are crackable this way; asymmetric ones (RS*/ES*)
would require the private key, not a guessable secret.
"""

from __future__ import annotations

from collections.abc import Iterable

from .decode import HMAC_ALGS, DecodedToken, verify_hmac

# A tiny wordlist of secrets that show up constantly in tutorials, defaults, and
# copy-pasted code. A real attack would use a large list (e.g. rockyou.txt); this
# is enough to demonstrate the risk and to catch the most careless cases.
COMMON_SECRETS = [
    "secret", "password", "123456", "changeme", "admin", "jwt", "token",
    "your-256-bit-secret", "your_jwt_secret", "supersecret", "test",
    "secretkey", "mysecret", "s3cr3t", "qwerty", "letmein", "default",
    "jwtsecret", "key", "password123",
]


def is_crackable(token: DecodedToken) -> bool:
    """True if the token uses an HMAC algorithm we can brute-force."""
    return token.alg in HMAC_ALGS


def crack_secret(
    token: DecodedToken,
    wordlist: Iterable[str] | None = None,
) -> str | None:
    """Try each candidate secret; return the first that verifies, else ``None``.

    Defaults to the built-in :data:`COMMON_SECRETS` list when no wordlist is
    given.
    """
    if not is_crackable(token):
        return None
    for candidate in (wordlist if wordlist is not None else COMMON_SECRETS):
        candidate = candidate.rstrip("\n")
        if not candidate:
            continue
        if verify_hmac(token, candidate):
            return candidate
    return None
