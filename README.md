# 🔑 jwt-inspector

![Python](https://img.shields.io/badge/Python-3776AB-?style=flat&logo=python&logoColor=white) ![Tests](https://img.shields.io/badge/tests-12%20passing-brightgreen?style=flat) ![License](https://img.shields.io/badge/license-MIT-green?style=flat) ![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-lightgrey?style=flat)

A **JSON Web Token (JWT) security analyzer**. It decodes a token, flags the
classic JWT vulnerabilities, verifies signatures, and can **brute-force weak
HMAC secrets** against a wordlist — all from the Python standard library.

```
Header
  { "alg": "HS256", "typ": "JWT" }
Payload
  { "sub": "1234", "name": "Antonis", "role": "user" }

Security findings
----------------------------------------------------
  [INFO]   Symmetric algorithm (HS256) — only as strong as its secret
  [MEDIUM] No expiration ('exp' claim missing) — token never expires
  [LOW]    No issued-at ('iat' claim missing)

Crack: trying 20 candidate secret(s)...
  CRACKED — the signing secret is: 'secret'
  With this secret an attacker can forge arbitrary tokens.
```

> Built as a learning project on **web authentication security** — how JWTs
> work, how they break, and why "just use a library" isn't enough if the token
> is misconfigured — for a cybersecurity portfolio.

---

## What's a JWT, and how does it break?

A JWT is three base64url parts joined by dots — `header.payload.signature`. The
header and payload are plain JSON (readable by anyone), and the signature is
what proves the token wasn't tampered with. Most JWT vulnerabilities come from
the signature being weak, missing, or mis-validated:

| Vulnerability | What this tool does |
| --- | --- |
| **`alg: none`** — token claims to need no signature | Flags it **CRITICAL** (classic auth bypass) |
| **Weak HMAC secret** — signed with `secret`, `password`, … | Cracks it offline against a wordlist |
| **No / expired / absurdly long expiry** | Flags the session-management risk |
| **Missing `iat`**, unknown algorithm, empty signature | Flags each with severity + fix |

The offline secret crack is the eye-opener: if a server signs HS256 tokens with
a guessable secret, an attacker never has to touch the server — they recompute
the signature locally and can then forge *any* token (e.g. flip `"role":"user"`
to `"role":"admin"`).

---

## Usage

```bash
# Decode + full security analysis:
python -m jwtinspect <token>

# Verify a signature with a known secret:
python -m jwtinspect <token> --secret my-signing-secret

# Try to brute-force the HMAC secret (built-in list of common secrets):
python -m jwtinspect <token> --crack

# ...or with your own wordlist:
python -m jwtinspect <token> --crack -w rockyou.txt
```

Exit code is **non-zero** when a HIGH/CRITICAL issue is found or the secret is
cracked — handy for a CI security gate.

---

## How it's built

- **`decode.py`** — base64url decode, JSON parse, and constant-time HMAC
  verify/sign (RFC 7519 / 7515). Only the symmetric HS\* family is implemented —
  those are the crackable ones.
- **`analyze.py`** — structural security checks over the header and claims.
- **`crack.py`** — recompute the HMAC per candidate secret and compare.
- **`cli.py`** — the command-line interface and colored report.

## No external dependencies

Uses only the Python standard library (`base64`, `hashlib`, `hmac`, `json`).
`pytest` is needed only to run the tests. Implementing JWT verification directly
(rather than importing a library) is the point — it's how you *understand* the
security model.

---

## Running the tests

```bash
pip install pytest
pytest
```

Fully offline: tokens are forged in-test with known secrets, then decoded,
analyzed, and cracked — including `alg:none`, expired tokens, and strong-secret
tokens that must **not** crack.

---

## Project layout

```
jwt-inspector/
├── jwtinspect/
│   ├── decode.py    # base64url + JSON + HMAC verify/sign
│   ├── analyze.py   # vulnerability findings
│   ├── crack.py     # wordlist secret cracking
│   └── cli.py       # command-line interface
└── tests/           # pytest suite (no network)
```

## Ethics

Analyze tokens you own or are authorized to test. Cracking JWT secrets for
tokens that aren't yours may be illegal — this is a defensive/educational tool.

## License

[MIT](LICENSE) — free to use, learn from, and build on.
