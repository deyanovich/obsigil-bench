# Benchmark protocol

Cross-language, cross-format comparison of obsigil against the
JWT family. Every language harness implements exactly this
protocol so the numbers are comparable within a language and
the sizes are comparable across languages.

## Formats

| id                 | what                                       |
|---|---|
| `obsigil-siv`      | obsigil, algorithm code 0 (AES-SIV), b64 encoding, mandate-only token |
| `jwt-hs256`        | JWS compact, HS256 (the shared-secret JWT everyone deploys) |
| `jwe-a256gcm`      | JWE compact, `dir` + A256GCM (the feature-equivalent: encrypted claims) |

`jwt-hs256` is the familiarity baseline; its claims are
world-readable. `jwe-a256gcm` is the capability baseline — the
JOSE construction you must deploy to match obsigil's
confidentiality.

## Keys (pinned)

- obsigil mandate key: 64 bytes, every byte `0x2a`.
- HS256 key: 32 bytes, every byte `0x2a`.
- JWE CEK (`dir`): 32 bytes, every byte `0x2a`.

## Claim profiles (pinned)

All three formats carry the same claim values. obsigil reserved
fields map to JWT registered claims: `tid` ↔ `jti`, `exp` ↔
`exp`, `sub` ↔ `sub`, `aud` ↔ `aud`, `iss` ↔ `iss`; application
claims are carried verbatim. The token id is pinned so sizes are
deterministic:

    tid / jti = "01920000-0000-7000-8000-000000000000"  (UUIDv7)

- **minimal** — `exp` 4000000000, the pinned `tid`/`jti`.
- **typical** — minimal + `sub` "user-42", `aud`
  ["invoice-api"], app claim `scope` = "read:invoices".
- **heavy** — typical + `iss` "auth.example", app claims:
  `tenant` = "acme-corp", `plan` = "enterprise", `roles` =
  ["admin","billing","reports","audit","support"], `region` =
  "eu-central-1", `features` = {"beta":true,"sso":true,
  "scim":false}, `quota` = 250000.

JWT/JWE header is the library's default for the algorithm
(typically `{"alg":...,"typ":"JWT"}` / `{"alg":"dir","enc":
"A256GCM"}`); do not minify or strip it — deployments don't.

## Measurements

For each (format, profile):

- **size** — token length in characters, minted once with the
  pinned id. For formats with a random component the library
  controls (JWE IV), mint 32 tokens and report the mode.

For each format, on the **typical** profile only:

- **mint** — tokens minted per second.
- **verify** — tokens verified (and claims decoded) per second,
  on a token minted once outside the loop. Verification must
  actually validate (signature/tag, expiry with a pinned clock
  where the API allows) and produce the claims.

Protocol: single thread; warm up ≥ 0.5 s, then measure ≥ 2 s of
iterations; `ops_per_sec = iterations / elapsed`. No batching
tricks, no reuse of parsed state between iterations.

## Output

Each harness writes `results/<language>.json`:

```json
{
  "language": "rust",
  "versions": {"obsigil": "1.0.0", "jsonwebtoken": "9.3.0"},
  "cpu": "contents of the model name / brand string",
  "results": [
    {"format": "obsigil-siv", "profile": "typical",
     "op": "mint", "ops_per_sec": 123456.7},
    {"format": "obsigil-siv", "profile": "minimal",
     "op": "size", "token_chars": 96}
  ]
}
```

`tools/collate.py` merges every `results/*.json` into
`RESULTS.md`.

## Fairness rules

- Use the language's *dominant* JOSE library, current stable
  release, its documented happy path — no exotic tuning for
  either side.
- Same claim values everywhere; nothing dropped because a format
  makes it awkward.
- Report what you measure. If a JOSE library wins a cell, it
  wins the cell; the published table carries the numbers as
  collated.
