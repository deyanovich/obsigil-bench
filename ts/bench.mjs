// obsigil-bench: TypeScript/Node harness.
//
// Implements ../PROTOCOL.md exactly: three formats (obsigil-siv,
// jwt-hs256, jwe-a256gcm), three pinned claim profiles, sizes for
// every (format, profile) pair, mint/verify throughput on the
// typical profile. Single-threaded; warmup >= 0.5 s, measure >= 2 s,
// timed with process.hrtime.bigint().
//
// obsigil's API is synchronous and is called directly; jose's API is
// Promise-based and each op is awaited inside the loop (that is the
// deployment reality for jose).

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mint, clauses } from "@obsigil/server";
import { SignJWT, jwtVerify, EncryptJWT, jwtDecrypt } from "jose";

const HERE = dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------- keys
// Pinned per PROTOCOL.md "Keys".
const OBSIGIL_KEY = new Uint8Array(64).fill(0x2a); // 64-byte mandate key
const HS256_KEY = new Uint8Array(32).fill(0x2a); // HS256 shared secret
const JWE_CEK = new Uint8Array(32).fill(0x2a); // dir + A256GCM CEK

// ------------------------------------------------------------- profiles
const TID = "01920000-0000-7000-8000-000000000000"; // pinned UUIDv7
const EXP = 4000000000;
const AUDIENCE = "invoice-api";

// Pinned verification clock (before EXP), so expiry is actually
// checked but never trips.
const NOW = 1750000000;
const NOW_DATE = new Date(NOW * 1000);

const PROFILES = {
  minimal: { app: {} },
  typical: {
    sub: "user-42",
    aud: ["invoice-api"],
    app: { scope: "read:invoices" },
  },
  heavy: {
    sub: "user-42",
    aud: ["invoice-api"],
    iss: "auth.example",
    app: {
      scope: "read:invoices",
      tenant: "acme-corp",
      plan: "enterprise",
      roles: ["admin", "billing", "reports", "audit", "support"],
      region: "eu-central-1",
      features: { beta: true, sso: true, scim: false },
      quota: 250000,
    },
  },
};

// ---------------------------------------------------------------- mints
/** obsigil, algorithm code 0 (AES-SIV, the default), b64, mandate-only. */
function mintObsigil(profile) {
  const input = {
    mandateKey: OBSIGIL_KEY,
    clauses: profile.app,
    exp: EXP,
    tid: TID,
  };
  if (profile.sub !== undefined) input.sub = profile.sub;
  if (profile.aud !== undefined) input.aud = profile.aud;
  if (profile.iss !== undefined) input.iss = profile.iss;
  return mint(input);
}

/** JWS compact, HS256, jose's documented happy path. */
async function mintJwt(profile) {
  let jwt = new SignJWT({ ...profile.app })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setJti(TID)
    .setExpirationTime(EXP);
  if (profile.sub !== undefined) jwt = jwt.setSubject(profile.sub);
  if (profile.aud !== undefined) jwt = jwt.setAudience(profile.aud);
  if (profile.iss !== undefined) jwt = jwt.setIssuer(profile.iss);
  return jwt.sign(HS256_KEY);
}

/** JWE compact, dir + A256GCM, jose EncryptJWT (JWT-shaped claims). */
async function mintJwe(profile) {
  let jwt = new EncryptJWT({ ...profile.app })
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setJti(TID)
    .setExpirationTime(EXP);
  if (profile.sub !== undefined) jwt = jwt.setSubject(profile.sub);
  if (profile.aud !== undefined) jwt = jwt.setAudience(profile.aud);
  if (profile.iss !== undefined) jwt = jwt.setIssuer(profile.iss);
  return jwt.encrypt(JWE_CEK);
}

// -------------------------------------------------------------- verifies
// Each validates the tag/signature, checks aud, and checks exp against
// the pinned clock, then produces the claims. Returns a claim-derived
// number so the result feeds the benchmark sink.
function verifyObsigil(token) {
  const c = clauses(token, { keys: OBSIGIL_KEY, audience: AUDIENCE, now: NOW });
  return c.exp;
}

async function verifyJwt(token) {
  const { payload } = await jwtVerify(token, HS256_KEY, {
    audience: AUDIENCE,
    currentDate: NOW_DATE,
  });
  return payload.exp;
}

async function verifyJwe(token) {
  const { payload } = await jwtDecrypt(token, JWE_CEK, {
    audience: AUDIENCE,
    currentDate: NOW_DATE,
  });
  return payload.exp;
}

// --------------------------------------------------------------- harness
const WARMUP_NS = 500_000_000n; // >= 0.5 s
const MEASURE_NS = 2_000_000_000n; // >= 2 s

let sink = 0; // keeps the JIT from eliding op results

function benchSync(fn) {
  let t0 = process.hrtime.bigint();
  while (process.hrtime.bigint() - t0 < WARMUP_NS) sink ^= fn();
  let iters = 0;
  t0 = process.hrtime.bigint();
  let now = t0;
  while (now - t0 < MEASURE_NS) {
    sink ^= fn();
    iters += 1;
    now = process.hrtime.bigint();
  }
  return iters / (Number(now - t0) / 1e9);
}

async function benchAsync(fn) {
  let t0 = process.hrtime.bigint();
  while (process.hrtime.bigint() - t0 < WARMUP_NS) sink ^= await fn();
  let iters = 0;
  t0 = process.hrtime.bigint();
  let now = t0;
  while (now - t0 < MEASURE_NS) {
    sink ^= await fn();
    iters += 1;
    now = process.hrtime.bigint();
  }
  return iters / (Number(now - t0) / 1e9);
}

function round1(x) {
  return Math.round(x * 10) / 10;
}

/** Most frequent value (mode) of an array. */
function mode(values) {
  const counts = new Map();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  let best;
  let bestCount = -1;
  for (const [v, n] of counts) {
    if (n > bestCount) {
      best = v;
      bestCount = n;
    }
  }
  return best;
}

// -------------------------------------------------------------- metadata
function cpuModel() {
  const line = readFileSync("/proc/cpuinfo", "utf8")
    .split("\n")
    .find((l) => l.startsWith("model name"));
  return line ? line.split(":").slice(1).join(":").trim() : "unknown";
}

function depVersion(name) {
  const p = join(HERE, "node_modules", name, "package.json");
  return JSON.parse(readFileSync(p, "utf8")).version;
}

// ------------------------------------------------------------------ main
async function main() {
  const results = [];

  const formats = [
    { id: "obsigil-siv", mint: mintObsigil, verify: verifyObsigil, sync: true },
    { id: "jwt-hs256", mint: mintJwt, verify: verifyJwt, sync: false },
    { id: "jwe-a256gcm", mint: mintJwe, verify: verifyJwe, sync: false },
  ];

  // Sizes: every (format, profile), pinned tid/jti. JWE carries a
  // random IV, so mint 32 and take the mode; the others are
  // deterministic and minted once.
  for (const fmt of formats) {
    for (const [profileName, profile] of Object.entries(PROFILES)) {
      let tokenChars;
      if (fmt.id === "jwe-a256gcm") {
        const lengths = [];
        for (let i = 0; i < 32; i += 1) {
          lengths.push((await fmt.mint(profile)).length);
        }
        tokenChars = mode(lengths);
      } else {
        tokenChars = (await fmt.mint(profile)).length;
      }
      results.push({
        format: fmt.id,
        profile: profileName,
        op: "size",
        token_chars: tokenChars,
      });
      console.log(`${fmt.id} ${profileName} size: ${tokenChars} chars`);
    }
  }

  // Throughput: typical profile only.
  const typical = PROFILES.typical;
  for (const fmt of formats) {
    const mintOps = fmt.sync
      ? benchSync(() => fmt.mint(typical).length)
      : await benchAsync(async () => (await fmt.mint(typical)).length);
    results.push({
      format: fmt.id,
      profile: "typical",
      op: "mint",
      ops_per_sec: round1(mintOps),
    });
    console.log(`${fmt.id} mint: ${round1(mintOps)} ops/s`);

    const token = await fmt.mint(typical); // minted once, outside the loop
    const verifyOps = fmt.sync
      ? benchSync(() => fmt.verify(token))
      : await benchAsync(() => fmt.verify(token));
    results.push({
      format: fmt.id,
      profile: "typical",
      op: "verify",
      ops_per_sec: round1(verifyOps),
    });
    console.log(`${fmt.id} verify: ${round1(verifyOps)} ops/s`);
  }

  const out = {
    language: "ts",
    versions: {
      "@obsigil/server": depVersion("@obsigil/server"),
      jose: depVersion("jose"),
      node: process.versions.node,
    },
    cpu: cpuModel(),
    results,
  };

  const outPath = join(HERE, "..", "results", "ts.json");
  writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
  console.log(`wrote ${outPath} (sink ${sink & 1})`);
}

await main();
