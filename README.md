# obsigil-bench

Cross-language benchmarks comparing
[obsigil](https://obsigil.org/) against the JWT family — token
size and mint/verify throughput, measured with the dominant JOSE
library of each language.

- **[PROTOCOL.md](PROTOCOL.md)** — the pinned protocol: formats,
  keys, claim profiles, measurement rules, output schema. Every
  harness implements exactly this, so numbers are comparable
  within a language and sizes are comparable across languages.
- **[RESULTS.md](RESULTS.md)** — the collated tables, generated
  by `tools/collate.py` from `results/*.json`.

## What is compared

| id | construction | role |
|---|---|---|
| `obsigil-siv` | obsigil, AES-SIV, b64, mandate-only | the subject |
| `jwt-hs256` | JWS compact, HS256 | the familiarity baseline (claims world-readable) |
| `jwe-a256gcm` | JWE compact, dir + A256GCM | the capability baseline (what JOSE needs for obsigil's confidentiality) |

Libraries: `jsonwebtoken` + `josekit` (Rust), `golang-jwt` +
`go-jose` (Go), `PyJWT` + `jwcrypto` (Python), `jose`
(TypeScript); obsigil is the published package in each language.

## Running

Each harness is standalone and writes
`results/<language>.json`:

```sh
(cd rust   && cargo run --release)
(cd go     && go run .)
(cd python && python -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python bench.py)
(cd ts     && pnpm install && node bench.mjs)
python3 tools/collate.py     # -> RESULTS.md
```

## Fairness

Same claim values in every format (nothing dropped because a
format makes it awkward), each library's documented happy path,
single thread, warmup then a ≥2 s measurement window, and
verification that actually validates (tag/signature, audience,
expiry) and decodes the claims. Results are published as
measured — including the cells where a JOSE library wins. See
PROTOCOL.md for the full rules.

Numbers in RESULTS.md come from single runs on an otherwise idle
laptop (the CPU is recorded per harness); treat them as
indicative magnitudes and ratios, not lab-grade measurements —
and rerun them yourself: everything here is pinned and
reproducible.

## License

Licensed under either of

- Apache License, Version 2.0
  ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.
