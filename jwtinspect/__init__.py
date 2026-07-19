"""jwt-inspector — decode and security-analyze JSON Web Tokens.

Flags common JWT weaknesses (alg:none, missing/expired expiry, unrecognized
algorithms) and can brute-force weak HMAC secrets against a wordlist.
"""

from .analyze import Finding, Severity, analyze, worst_severity
from .crack import COMMON_SECRETS, crack_secret, is_crackable
from .decode import DecodedToken, decode, encode_hmac, verify_hmac

__version__ = "1.0.0"

__all__ = [
    "decode",
    "DecodedToken",
    "verify_hmac",
    "encode_hmac",
    "analyze",
    "Finding",
    "Severity",
    "worst_severity",
    "crack_secret",
    "is_crackable",
    "COMMON_SECRETS",
]
