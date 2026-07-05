//! obsigil-bench Rust harness. Implements PROTOCOL.md exactly:
//! three formats (obsigil-siv, jwt-hs256, jwe-a256gcm), three pinned
//! claim profiles, size for every (format, profile), mint/verify
//! throughput on the typical profile, JSON written to
//! ../results/rust.json.

use std::collections::HashMap;
use std::hint::black_box;
use std::path::Path;
use std::time::{Duration, Instant, UNIX_EPOCH};

use jsonwebtoken::{
    decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use josekit::jwe::{JweHeader, Dir};
use josekit::jwt::{self, JwtPayload, JwtPayloadValidator};
use obsigil::{Issuer, MandateKey, NoApp, Uuid, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ---- pinned constants (PROTOCOL.md) --------------------------------

const TID: &str = "01920000-0000-7000-8000-000000000000";
const EXP: u64 = 4_000_000_000;
/// Pinned verification clock (< EXP), for APIs that allow one.
const NOW: u64 = 1_751_000_000;

const OBSIGIL_KEY: [u8; 64] = [0x2a; 64];
const HS256_KEY: [u8; 32] = [0x2a; 32];
const JWE_CEK: [u8; 32] = [0x2a; 32];

// ---- claim shapes ---------------------------------------------------

#[derive(Serialize, Deserialize)]
struct Features {
    beta: bool,
    sso: bool,
    scim: bool,
}

fn features() -> Features {
    Features { beta: true, sso: true, scim: false }
}

const ROLES: [&str; 5] = ["admin", "billing", "reports", "audit", "support"];

// obsigil application clauses (reserved fields go through the builder).
#[derive(Serialize, Deserialize)]
struct AppTypical {
    scope: String,
}

#[derive(Serialize, Deserialize)]
struct AppHeavy {
    scope: String,
    tenant: String,
    plan: String,
    roles: Vec<String>,
    region: String,
    features: Features,
    quota: u64,
}

fn app_typical() -> AppTypical {
    AppTypical { scope: "read:invoices".into() }
}

fn app_heavy() -> AppHeavy {
    AppHeavy {
        scope: "read:invoices".into(),
        tenant: "acme-corp".into(),
        plan: "enterprise".into(),
        roles: ROLES.iter().map(|s| s.to_string()).collect(),
        region: "eu-central-1".into(),
        features: features(),
        quota: 250_000,
    }
}

// JWT/JWE claim sets (registered + application claims in one object).
#[derive(Serialize, Deserialize)]
struct JwtMinimal {
    exp: u64,
    jti: String,
}

#[derive(Serialize, Deserialize)]
struct JwtTypical {
    exp: u64,
    jti: String,
    sub: String,
    aud: Vec<String>,
    scope: String,
}

#[derive(Serialize, Deserialize)]
struct JwtHeavy {
    exp: u64,
    jti: String,
    sub: String,
    aud: Vec<String>,
    iss: String,
    scope: String,
    tenant: String,
    plan: String,
    roles: Vec<String>,
    region: String,
    features: Features,
    quota: u64,
}

fn jwt_minimal() -> JwtMinimal {
    JwtMinimal { exp: EXP, jti: TID.into() }
}

fn jwt_typical() -> JwtTypical {
    JwtTypical {
        exp: EXP,
        jti: TID.into(),
        sub: "user-42".into(),
        aud: vec!["invoice-api".into()],
        scope: "read:invoices".into(),
    }
}

fn jwt_heavy() -> JwtHeavy {
    JwtHeavy {
        exp: EXP,
        jti: TID.into(),
        sub: "user-42".into(),
        aud: vec!["invoice-api".into()],
        iss: "auth.example".into(),
        scope: "read:invoices".into(),
        tenant: "acme-corp".into(),
        plan: "enterprise".into(),
        roles: ROLES.iter().map(|s| s.to_string()).collect(),
        region: "eu-central-1".into(),
        features: features(),
        quota: 250_000,
    }
}

// ---- timing loop (PROTOCOL.md: warmup >= 0.5 s, measure >= 2 s) -----

fn bench<F: FnMut()>(label: &str, mut f: F) -> f64 {
    eprintln!("  bench {label}: warmup...");
    let warm = Instant::now();
    while warm.elapsed() < Duration::from_millis(500) {
        f();
    }
    eprintln!("  bench {label}: measuring...");
    let start = Instant::now();
    let mut iters: u64 = 0;
    let elapsed = loop {
        f();
        iters += 1;
        if iters % 256 == 0 {
            let e = start.elapsed();
            if e >= Duration::from_secs(2) {
                break e;
            }
        }
    };
    let ops = iters as f64 / elapsed.as_secs_f64();
    eprintln!("  bench {label}: {iters} iters in {:.3} s -> {ops:.0} ops/sec", elapsed.as_secs_f64());
    ops
}

/// Mode of a list of token lengths (for formats with a random IV).
fn mode(lengths: &[usize]) -> usize {
    let mut counts: HashMap<usize, usize> = HashMap::new();
    for &l in lengths {
        *counts.entry(l).or_insert(0) += 1;
    }
    counts.into_iter().max_by_key(|&(_, c)| c).map(|(l, _)| l).unwrap()
}

// ---- obsigil --------------------------------------------------------

fn mandate_key() -> MandateKey {
    MandateKey::from_bytes(OBSIGIL_KEY).expect("64-byte mandate key")
}

fn obsigil_mint_minimal(issuer: &Issuer, tid: Uuid) -> String {
    issuer
        .clauses(&NoApp::default())
        .exp(EXP as i64)
        .tid(tid)
        .mint()
        .expect("obsigil mint minimal")
}

fn obsigil_mint_typical(issuer: &Issuer, tid: Uuid, app: &AppTypical) -> String {
    issuer
        .clauses(app)
        .exp(EXP as i64)
        .tid(tid)
        .subject("user-42")
        .audience(["invoice-api"])
        .mint()
        .expect("obsigil mint typical")
}

fn obsigil_mint_heavy(issuer: &Issuer, tid: Uuid, app: &AppHeavy) -> String {
    issuer
        .clauses(app)
        .exp(EXP as i64)
        .tid(tid)
        .subject("user-42")
        .audience(["invoice-api"])
        .issuer("auth.example")
        .mint()
        .expect("obsigil mint heavy")
}

// ---- jwt-hs256 ------------------------------------------------------

fn hs256_validation() -> Validation {
    let mut v = Validation::new(Algorithm::HS256);
    v.set_audience(&["invoice-api"]);
    v
}

// ---- jwe-a256gcm (josekit, dir + A256GCM) ---------------------------

// Header is the algorithm-defined minimum {"alg":"dir","enc":"A256GCM"},
// matching what jwcrypto (python) and jose (ts) emit for dir+A256GCM, so
// JWE sizes are comparable across the language harnesses.
fn jwe_header() -> JweHeader {
    let mut header = JweHeader::new();
    header.set_content_encryption("A256GCM");
    header
}

fn jwe_payload_minimal() -> JwtPayload {
    let mut p = JwtPayload::new();
    p.set_expires_at(&(UNIX_EPOCH + Duration::from_secs(EXP)));
    p.set_jwt_id(TID);
    p
}

fn jwe_payload_typical() -> JwtPayload {
    let mut p = jwe_payload_minimal();
    p.set_subject("user-42");
    p.set_claim("aud", Some(json!(["invoice-api"]))).expect("aud claim");
    p.set_claim("scope", Some(json!("read:invoices"))).expect("scope claim");
    p
}

fn jwe_payload_heavy() -> JwtPayload {
    let mut p = jwe_payload_typical();
    p.set_issuer("auth.example");
    p.set_claim("tenant", Some(json!("acme-corp"))).expect("tenant");
    p.set_claim("plan", Some(json!("enterprise"))).expect("plan");
    p.set_claim("roles", Some(json!(ROLES))).expect("roles");
    p.set_claim("region", Some(json!("eu-central-1"))).expect("region");
    p.set_claim("features", Some(json!({"beta": true, "sso": true, "scim": false})))
        .expect("features");
    p.set_claim("quota", Some(json!(250_000u64))).expect("quota");
    p
}

// ---- metadata -------------------------------------------------------

fn cargo_lock_version(lock: &str, name: &str) -> String {
    let needle = format!("name = \"{name}\"");
    let mut in_pkg = false;
    for line in lock.lines() {
        let line = line.trim();
        if line == needle {
            in_pkg = true;
        } else if in_pkg {
            if let Some(v) = line.strip_prefix("version = \"") {
                return v.trim_end_matches('"').to_string();
            }
            if line.starts_with("[[package]]") {
                in_pkg = false;
            }
        }
    }
    "unknown".to_string()
}

fn cpu_model() -> String {
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    for line in info.lines() {
        if line.starts_with("model name") {
            if let Some((_, v)) = line.split_once(':') {
                return v.trim().to_string();
            }
        }
    }
    "unknown".to_string()
}

fn size_entry(format: &str, profile: &str, chars: usize) -> Value {
    json!({"format": format, "profile": profile, "op": "size", "token_chars": chars})
}

fn ops_entry(format: &str, op: &str, ops: f64) -> Value {
    json!({"format": format, "profile": "typical", "op": op, "ops_per_sec": ops})
}

// ---- main -----------------------------------------------------------

fn main() {
    let tid = Uuid::parse_str(TID).expect("pinned UUIDv7");
    let mut results: Vec<Value> = Vec::new();

    // ================= obsigil-siv =================
    eprintln!("[obsigil-siv]");
    let issuer = Issuer::new(mandate_key());
    let verify_key = mandate_key();
    let app_t = app_typical();
    let app_h = app_heavy();

    let tok_min = obsigil_mint_minimal(&issuer, tid);
    let tok_typ = obsigil_mint_typical(&issuer, tid, &app_t);
    let tok_hvy = obsigil_mint_heavy(&issuer, tid, &app_h);
    eprintln!("  sizes: minimal={} typical={} heavy={}", tok_min.chars().count(), tok_typ.chars().count(), tok_hvy.chars().count());
    results.push(size_entry("obsigil-siv", "minimal", tok_min.chars().count()));
    results.push(size_entry("obsigil-siv", "typical", tok_typ.chars().count()));
    results.push(size_entry("obsigil-siv", "heavy", tok_hvy.chars().count()));

    let ops = bench("obsigil-siv mint", || {
        black_box(obsigil_mint_typical(&issuer, tid, &app_t));
    });
    results.push(ops_entry("obsigil-siv", "mint", ops));

    {
        let verifier = Verifier::new().key(&verify_key).audience("invoice-api").now(NOW as i64);
        let clauses = verifier
            .clauses::<AppTypical>(&tok_typ)
            .expect("obsigil verify sanity");
        assert_eq!(clauses.app().scope, "read:invoices");
        assert_eq!(clauses.subject(), Some("user-42"));
        let ops = bench("obsigil-siv verify", || {
            let c = verifier
                .clauses::<AppTypical>(black_box(&tok_typ))
                .expect("obsigil verify");
            black_box(c);
        });
        results.push(ops_entry("obsigil-siv", "verify", ops));
    }

    // ================= jwt-hs256 =================
    eprintln!("[jwt-hs256]");
    let enc_key = EncodingKey::from_secret(&HS256_KEY);
    let dec_key = DecodingKey::from_secret(&HS256_KEY);
    let header = Header::default(); // {"alg":"HS256","typ":"JWT"}
    let validation = hs256_validation();

    let jwt_min = encode(&header, &jwt_minimal(), &enc_key).expect("hs256 minimal");
    let jwt_typ_claims = jwt_typical();
    let jwt_typ = encode(&header, &jwt_typ_claims, &enc_key).expect("hs256 typical");
    let jwt_hvy = encode(&header, &jwt_heavy(), &enc_key).expect("hs256 heavy");
    eprintln!("  sizes: minimal={} typical={} heavy={}", jwt_min.chars().count(), jwt_typ.chars().count(), jwt_hvy.chars().count());
    results.push(size_entry("jwt-hs256", "minimal", jwt_min.chars().count()));
    results.push(size_entry("jwt-hs256", "typical", jwt_typ.chars().count()));
    results.push(size_entry("jwt-hs256", "heavy", jwt_hvy.chars().count()));

    let ops = bench("jwt-hs256 mint", || {
        black_box(encode(&header, &jwt_typ_claims, &enc_key).expect("hs256 mint"));
    });
    results.push(ops_entry("jwt-hs256", "mint", ops));

    {
        let data = decode::<JwtTypical>(&jwt_typ, &dec_key, &validation)
            .expect("hs256 verify sanity");
        assert_eq!(data.claims.scope, "read:invoices");
        let ops = bench("jwt-hs256 verify", || {
            let d = decode::<JwtTypical>(black_box(&jwt_typ), &dec_key, &validation)
                .expect("hs256 verify");
            black_box(d);
        });
        results.push(ops_entry("jwt-hs256", "verify", ops));
    }

    // ================= jwe-a256gcm =================
    eprintln!("[jwe-a256gcm]");
    let jwe_hdr = jwe_header();
    let encrypter = Dir.encrypter_from_bytes(&JWE_CEK).expect("jwe encrypter");
    let decrypter = Dir.decrypter_from_bytes(&JWE_CEK).expect("jwe decrypter");
    let mut validator = JwtPayloadValidator::new();
    validator.set_base_time(UNIX_EPOCH + Duration::from_secs(NOW));
    validator.set_audience("invoice-api");

    // Random IV: mint 32 per profile, report the mode of the lengths.
    let payload_min = jwe_payload_minimal();
    let payload_typ = jwe_payload_typical();
    let payload_hvy = jwe_payload_heavy();
    for (profile, payload) in [
        ("minimal", &payload_min),
        ("typical", &payload_typ),
        ("heavy", &payload_hvy),
    ] {
        let lengths: Vec<usize> = (0..32)
            .map(|_| {
                jwt::encode_with_encrypter(payload, &jwe_hdr, &encrypter)
                    .expect("jwe mint")
                    .chars()
                    .count()
            })
            .collect();
        let m = mode(&lengths);
        eprintln!("  size {profile}: mode={m} (of 32 mints)");
        results.push(size_entry("jwe-a256gcm", profile, m));
    }

    let ops = bench("jwe-a256gcm mint", || {
        black_box(
            jwt::encode_with_encrypter(&payload_typ, &jwe_hdr, &encrypter)
                .expect("jwe mint"),
        );
    });
    results.push(ops_entry("jwe-a256gcm", "mint", ops));

    {
        let jwe_tok =
            jwt::encode_with_encrypter(&payload_typ, &jwe_hdr, &encrypter).expect("jwe token");
        let (payload, _header) =
            jwt::decode_with_decrypter(&jwe_tok, &decrypter).expect("jwe verify sanity");
        validator.validate(&payload).expect("jwe validate sanity");
        assert_eq!(payload.claim("scope"), Some(&json!("read:invoices")));
        let ops = bench("jwe-a256gcm verify", || {
            let (payload, _header) =
                jwt::decode_with_decrypter(black_box(&jwe_tok), &decrypter)
                    .expect("jwe verify");
            validator.validate(&payload).expect("jwe validate");
            black_box(payload);
        });
        results.push(ops_entry("jwe-a256gcm", "verify", ops));
    }

    // ================= output =================
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read_to_string(manifest_dir.join("Cargo.lock"))
        .expect("Cargo.lock");
    let versions: HashMap<&str, String> = ["obsigil", "jsonwebtoken", "josekit", "serde_json"]
        .iter()
        .map(|&name| (name, cargo_lock_version(&lock, name)))
        .collect();

    let out = json!({
        "language": "rust",
        "versions": versions,
        "cpu": cpu_model(),
        "results": results,
    });

    let out_path = manifest_dir.join("../results/rust.json");
    let mut body = serde_json::to_string_pretty(&out).expect("serialize results");
    body.push('\n');
    std::fs::write(&out_path, body).expect("write results/rust.json");
    eprintln!("wrote {}", out_path.display());
}
