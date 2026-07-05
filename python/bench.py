#!/usr/bin/env python
"""obsigil-bench Python harness.

Implements ../PROTOCOL.md exactly: three formats (obsigil-siv,
jwt-hs256, jwe-a256gcm), three pinned claim profiles, token sizes
for every (format, profile), and mint/verify throughput on the
typical profile. Writes ../results/python.json.
"""

from __future__ import annotations

import base64
import json
import statistics
import time
from importlib import metadata
from pathlib import Path

import jwt as pyjwt
from jwcrypto import jwk
from jwcrypto import jwt as jwcjwt
from obsigil import Obsigil

# --- pinned protocol constants (PROTOCOL.md) ---

TID = "01920000-0000-7000-8000-000000000000"  # UUIDv7, pinned
EXP = 4_000_000_000

OBSIGIL_KEY = bytes([0x2A]) * 64  # obsigil mandate key
HS256_KEY = bytes([0x2A]) * 32    # JWS HS256 shared secret
JWE_CEK = bytes([0x2A]) * 32      # JWE dir CEK (A256GCM)

AUDIENCE = "invoice-api"
PINNED_NOW = 1_900_000_000  # verify-side clock, where the API allows

WARMUP_SECONDS = 0.5
MEASURE_SECONDS = 2.0
JWE_SIZE_SAMPLES = 32  # random IV: mint 32, report the mode

# Claim profiles. Reserved fields map tid<->jti, exp, sub, aud, iss;
# app claims are carried verbatim in every format.
PROFILES = {
    "minimal": {
        "exp": EXP, "sub": None, "aud": None, "iss": None,
        "app": {},
    },
    "typical": {
        "exp": EXP, "sub": "user-42", "aud": [AUDIENCE], "iss": None,
        "app": {"scope": "read:invoices"},
    },
    "heavy": {
        "exp": EXP, "sub": "user-42", "aud": [AUDIENCE],
        "iss": "auth.example",
        "app": {
            "scope": "read:invoices",
            "tenant": "acme-corp",
            "plan": "enterprise",
            "roles": ["admin", "billing", "reports", "audit", "support"],
            "region": "eu-central-1",
            "features": {"beta": True, "sso": True, "scim": False},
            "quota": 250000,
        },
    },
}

# JWE key object (key setup, done once — deployments hold the key).
JWE_KEY = jwk.JWK(
    kty="oct",
    k=base64.urlsafe_b64encode(JWE_CEK).rstrip(b"=").decode(),
)


def jose_payload(profile: dict) -> dict:
    """The JWT/JWE claims set for a profile (registered + app claims)."""
    payload = {"exp": profile["exp"], "jti": TID}
    for name in ("sub", "aud", "iss"):
        if profile[name] is not None:
            payload[name] = profile[name]
    payload.update(profile["app"])
    return payload


# --- mint (one token, pinned id) ---

def mint_obsigil(profile: dict) -> str:
    return Obsigil.mint(
        clauses=profile["app"],
        mandate_key=OBSIGIL_KEY,
        exp=profile["exp"],
        tid=TID,
        sub=profile["sub"],
        aud=profile["aud"],
        iss=profile["iss"],
    ).token()


def mint_jwt(profile: dict) -> str:
    return pyjwt.encode(jose_payload(profile), HS256_KEY, algorithm="HS256")


def mint_jwe(profile: dict) -> str:
    token = jwcjwt.JWT(
        header={"alg": "dir", "enc": "A256GCM"},
        claims=jose_payload(profile),
    )
    token.make_encrypted_token(JWE_KEY)
    return token.serialize()


# --- verify (validate signature/tag + expiry + audience, decode claims) ---

def verify_obsigil(token: str) -> dict:
    return Obsigil(
        token, keys=OBSIGIL_KEY, audience=AUDIENCE, now=PINNED_NOW,
    ).clauses()


def verify_jwt(token: str) -> dict:
    return pyjwt.decode(
        token, HS256_KEY, algorithms=["HS256"], audience=AUDIENCE,
    )


def verify_jwe(token: str) -> dict:
    verified = jwcjwt.JWT(
        key=JWE_KEY, jwt=token, expected_type="JWE",
        check_claims={"exp": None, "aud": AUDIENCE},
    )
    return json.loads(verified.claims)


FORMATS = {
    "obsigil-siv": (mint_obsigil, verify_obsigil),
    "jwt-hs256": (mint_jwt, verify_jwt),
    "jwe-a256gcm": (mint_jwe, verify_jwe),
}


# --- measurement protocol: single thread, warmup >= 0.5 s, measure >= 2 s ---

def ops_per_sec(fn) -> float:
    deadline = time.perf_counter() + WARMUP_SECONDS
    while time.perf_counter() < deadline:
        fn()
    iterations = 0
    start = time.perf_counter()
    deadline = start + MEASURE_SECONDS
    now = start
    while now < deadline:
        fn()
        iterations += 1
        now = time.perf_counter()
    return iterations / (now - start)


def token_chars(format_id: str, mint, profile: dict) -> int:
    if format_id == "jwe-a256gcm":
        return statistics.mode(
            len(mint(profile)) for _ in range(JWE_SIZE_SAMPLES)
        )
    return len(mint(profile))


def cpu_model() -> str:
    with open("/proc/cpuinfo", encoding="utf-8") as f:
        for line in f:
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return "unknown"


def main() -> None:
    results = []

    for format_id, (mint, _verify) in FORMATS.items():
        for profile_name, profile in PROFILES.items():
            results.append({
                "format": format_id,
                "profile": profile_name,
                "op": "size",
                "token_chars": token_chars(format_id, mint, profile),
            })

    typical = PROFILES["typical"]
    for format_id, (mint, verify) in FORMATS.items():
        results.append({
            "format": format_id,
            "profile": "typical",
            "op": "mint",
            "ops_per_sec": round(ops_per_sec(lambda: mint(typical)), 1),
        })
        token = mint(typical)
        claims = verify(token)  # sanity: verification produces the claims
        assert claims["scope"] == "read:invoices", format_id
        results.append({
            "format": format_id,
            "profile": "typical",
            "op": "verify",
            "ops_per_sec": round(ops_per_sec(lambda: verify(token)), 1),
        })

    report = {
        "language": "python",
        "versions": {
            name: metadata.version(name)
            for name in ("obsigil", "PyJWT", "jwcrypto")
        },
        "cpu": cpu_model(),
        "results": results,
    }

    out = Path(__file__).resolve().parent.parent / "results" / "python.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
