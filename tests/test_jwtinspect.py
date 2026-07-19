"""Tests for JWT decoding, analysis, and secret cracking (no network)."""

import time

from jwtinspect import (
    Severity,
    analyze,
    crack_secret,
    decode,
    encode_hmac,
    is_crackable,
    verify_hmac,
)
from jwtinspect.decode import b64url_encode

NOW = 1_700_000_000


def _titles(findings):
    return [f.title for f in findings]


def _severities(findings):
    return {f.severity for f in findings}


def test_decode_roundtrip():
    token_str = encode_hmac(
        {"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "role": "admin"}, "secret"
    )
    tok = decode(token_str)
    assert tok.header["alg"] == "HS256"
    assert tok.payload["sub"] == "alice"
    assert tok.payload["role"] == "admin"


def test_decode_rejects_non_jwt():
    for bad in ("", "abc", "a.b", "a.b.c.d"):
        try:
            decode(bad)
            assert False, f"expected ValueError for {bad!r}"
        except ValueError:
            pass


def test_verify_hmac_true_and_false():
    token_str = encode_hmac({"alg": "HS256"}, {"sub": "x"}, "correct-horse")
    tok = decode(token_str)
    assert verify_hmac(tok, "correct-horse") is True
    assert verify_hmac(tok, "wrong") is False


def test_alg_none_is_critical():
    # Build an unsigned token with alg=none.
    h = b64url_encode(b'{"alg":"none","typ":"JWT"}')
    p = b64url_encode(b'{"sub":"attacker"}')
    tok = decode(f"{h}.{p}.")
    findings = analyze(tok, now=NOW)
    assert Severity.CRITICAL in _severities(findings)
    assert any("none" in t.lower() for t in _titles(findings))


def test_missing_exp_flagged():
    tok = decode(encode_hmac({"alg": "HS256"}, {"sub": "a", "iat": NOW}, "s"))
    findings = analyze(tok, now=NOW)
    assert any("expiration" in t.lower() for t in _titles(findings))


def test_expired_token_flagged():
    tok = decode(encode_hmac({"alg": "HS256"}, {"exp": NOW - 10, "iat": NOW - 100}, "s"))
    findings = analyze(tok, now=NOW)
    assert any("expired" in t.lower() for t in _titles(findings))


def test_long_expiry_flagged():
    tok = decode(encode_hmac(
        {"alg": "HS256"}, {"exp": NOW + 5 * 365 * 24 * 3600, "iat": NOW}, "s"
    ))
    findings = analyze(tok, now=NOW)
    assert any("long expiration" in t.lower() for t in _titles(findings))


def test_hmac_note_present_for_hs256():
    tok = decode(encode_hmac({"alg": "HS256"}, {"exp": NOW + 60, "iat": NOW}, "s"))
    findings = analyze(tok, now=NOW)
    assert any("symmetric" in t.lower() for t in _titles(findings))


def test_crack_finds_weak_builtin_secret():
    tok = decode(encode_hmac({"alg": "HS256"}, {"sub": "a"}, "password"))
    assert is_crackable(tok)
    assert crack_secret(tok) == "password"


def test_crack_fails_on_strong_secret():
    tok = decode(encode_hmac({"alg": "HS256"}, {"sub": "a"},
                             "9f8a7b6c5d4e3f2a1b0c-not-in-any-list"))
    assert crack_secret(tok) is None


def test_crack_with_custom_wordlist():
    tok = decode(encode_hmac({"alg": "HS256"}, {"sub": "a"}, "hunter2"))
    assert crack_secret(tok, ["nope", "hunter2", "other"]) == "hunter2"


def test_healthy_token_has_no_high_severity():
    tok = decode(encode_hmac(
        {"alg": "HS256"}, {"sub": "a", "iat": NOW, "exp": NOW + 300}, "s"
    ))
    findings = analyze(tok, now=NOW)
    assert Severity.CRITICAL not in _severities(findings)
    assert Severity.HIGH not in _severities(findings)
