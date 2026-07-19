"""Flag common JWT security weaknesses in a decoded token.

These are the issues that show up again and again in real JWT bugs:

* **``alg: none``** — the token claims to need no signature. If a server honors
  it, anyone can forge any token. This is the classic JWT auth bypass.
* **Algorithm confusion** — a token signed with a symmetric key but presented
  under an asymmetric alg (or vice-versa) can trick naive verifiers.
* **Missing / expired / absurdly long expiry** — tokens that never expire (or
  already have) are a session-management problem.

Detection is purely structural — it reasons about the header and claims. It does
not (and cannot) know whether the *server* validates properly; it flags the
token-level smells that make server mistakes exploitable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum

from .decode import HMAC_ALGS, DecodedToken

# One year, in seconds — expirations well beyond this are worth flagging.
_LONG_EXPIRY = 365 * 24 * 3600


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    severity: Severity
    title: str
    detail: str
    advice: str


def analyze(token: DecodedToken, *, now: int | None = None) -> list[Finding]:
    """Return a list of security :class:`Finding` objects for a decoded token."""
    now = int(time.time()) if now is None else now
    findings: list[Finding] = []
    alg = token.alg

    # --- Algorithm checks -------------------------------------------------
    if alg.lower() == "none" or alg == "":
        findings.append(Finding(
            Severity.CRITICAL,
            "Algorithm is 'none' (no signature)",
            "The header requests the 'none' algorithm, meaning the token is "
            "unsigned. A server that accepts this trusts arbitrary, forgeable tokens.",
            "Reject 'none' outright; pin the expected algorithm on the server side.",
        ))
    elif alg not in HMAC_ALGS and not alg.startswith(("RS", "ES", "PS")):
        findings.append(Finding(
            Severity.MEDIUM,
            f"Unrecognized algorithm '{alg}'",
            "The signing algorithm is not a standard JWS algorithm.",
            "Use a vetted algorithm (e.g. RS256 or HS256) and pin it server-side.",
        ))

    if token.signature == b"" and alg.lower() != "none":
        findings.append(Finding(
            Severity.HIGH,
            "Empty signature",
            f"The token declares '{alg}' but carries no signature bytes.",
            "Treat as unsigned and reject.",
        ))

    if alg in HMAC_ALGS:
        findings.append(Finding(
            Severity.INFO,
            f"Symmetric algorithm ({alg})",
            "HMAC tokens are only as strong as their secret. A weak or default "
            "secret can be brute-forced offline (try the --crack option).",
            "Use a long, random secret (32+ bytes) that isn't in any wordlist.",
        ))

    # --- Claim / lifetime checks -----------------------------------------
    payload = token.payload
    exp = payload.get("exp")
    if exp is None:
        findings.append(Finding(
            Severity.MEDIUM,
            "No expiration ('exp' claim missing)",
            "The token never expires, so a leaked token is valid forever.",
            "Always set a short 'exp'; rotate/refresh tokens.",
        ))
    elif isinstance(exp, (int, float)):
        if exp < now:
            findings.append(Finding(
                Severity.INFO,
                "Token is expired",
                f"'exp' ({int(exp)}) is in the past.",
                "Expired — a correct server will already reject it.",
            ))
        elif exp - now > _LONG_EXPIRY:
            findings.append(Finding(
                Severity.LOW,
                "Very long expiration",
                f"'exp' is more than a year away ({int(exp - now)}s from now).",
                "Prefer short-lived access tokens with refresh tokens.",
            ))

    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and nbf > now:
        findings.append(Finding(
            Severity.INFO,
            "Token not yet valid ('nbf' in the future)",
            f"'nbf' ({int(nbf)}) is later than now.",
            "This token becomes valid later; verify the clock is correct.",
        ))

    if "iat" not in payload:
        findings.append(Finding(
            Severity.LOW,
            "No issued-at ('iat' claim missing)",
            "Without 'iat', you can't reason about token age or detect replay windows.",
            "Include 'iat' when issuing tokens.",
        ))

    if not findings:
        findings.append(Finding(
            Severity.INFO, "No obvious token-level issues",
            "The token's structure and claims look reasonable.",
            "Server-side validation still matters — always pin the algorithm.",
        ))
    return findings


def worst_severity(findings: list[Finding]) -> Severity:
    order = list(Severity)
    return max(findings, key=lambda f: order.index(f.severity)).severity
