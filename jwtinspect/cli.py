"""Command-line interface for jwt-inspector.

Usage::

    python -m jwtinspect <token>                    # decode + security analysis
    python -m jwtinspect <token> --secret mysecret  # verify the signature
    python -m jwtinspect <token> --crack            # try the built-in wordlist
    python -m jwtinspect <token> --crack -w rockyou.txt

Exits non-zero when a HIGH or CRITICAL issue is found (e.g. alg:none, or a
cracked secret), so it can gate a CI security check.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .analyze import Severity, analyze, worst_severity
from .crack import COMMON_SECRETS, crack_secret, is_crackable
from .decode import decode, verify_hmac

_SEV_COLOR = {
    Severity.INFO: "\033[96m",
    Severity.LOW: "\033[92m",
    Severity.MEDIUM: "\033[93m",
    Severity.HIGH: "\033[91m",
    Severity.CRITICAL: "\033[95m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="jwtinspect",
        description="Decode and security-analyze a JSON Web Token (JWT).",
    )
    parser.add_argument("token", help="the JWT to inspect")
    parser.add_argument("--secret", help="verify the HMAC signature with this secret")
    parser.add_argument("--crack", action="store_true",
                        help="attempt to brute-force the HMAC secret")
    parser.add_argument("-w", "--wordlist",
                        help="wordlist file to use with --crack (default: built-in)")
    parser.add_argument("--version", action="version",
                        version=f"jwt-inspector {__version__}")
    return parser.parse_args(argv)


def _load_wordlist(path: str | None):
    if not path:
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [line.rstrip("\n") for line in fh]


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    use_color = sys.stdout.isatty()

    def bold(t: str) -> str:
        return f"{_BOLD}{t}{_RESET}" if use_color else t

    try:
        token = decode(args.token)
    except ValueError as exc:
        print(f"Could not decode token: {exc}", file=sys.stderr)
        return 2

    print(f"\n{bold('Header')}")
    print("  " + json.dumps(token.header, indent=2).replace("\n", "\n  "))
    print(f"\n{bold('Payload')}")
    print("  " + json.dumps(token.payload, indent=2).replace("\n", "\n  "))

    # Optional: verify a supplied secret.
    if args.secret is not None:
        ok = verify_hmac(token, args.secret)
        status = "VALID" if ok else "INVALID"
        color = _SEV_COLOR[Severity.LOW if ok else Severity.HIGH] if use_color else ""
        reset = _RESET if use_color else ""
        print(f"\n{bold('Signature check')}: {color}{status}{reset} "
              f"for the provided secret")

    # Security findings.
    findings = analyze(token)
    print(f"\n{bold('Security findings')}")
    print("-" * 52)
    for f in findings:
        color = _SEV_COLOR[f.severity] if use_color else ""
        reset = _RESET if use_color else ""
        print(f"  {color}[{f.severity.value.upper()}]{reset} {f.title}")
        print(f"      {f.detail}")
        print(f"      → {f.advice}")

    cracked = None
    if args.crack:
        if not is_crackable(token):
            print(f"\n{bold('Crack')}: token uses '{token.alg}', not an HMAC "
                  "algorithm — a wordlist attack does not apply.")
        else:
            wl = _load_wordlist(args.wordlist)
            n = len(wl) if wl is not None else len(COMMON_SECRETS)
            print(f"\n{bold('Crack')}: trying {n} candidate secret(s)...")
            cracked = crack_secret(token, wl)
            if cracked is not None:
                color = _SEV_COLOR[Severity.CRITICAL] if use_color else ""
                reset = _RESET if use_color else ""
                print(f"  {color}CRACKED{reset} — the signing secret is: "
                      f"{cracked!r}")
                print("  With this secret an attacker can forge arbitrary tokens.")
            else:
                print("  Not cracked with this wordlist.")

    print()
    worst = worst_severity(findings)
    if cracked is not None or worst in (Severity.HIGH, Severity.CRITICAL):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
