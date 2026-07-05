// Benchmark harness for the Go implementations of the three
// formats pinned by ../PROTOCOL.md: obsigil-siv (obsigil.org/go),
// jwt-hs256 (github.com/golang-jwt/jwt/v5), and jwe-a256gcm
// (github.com/go-jose/go-jose/v4). Emits ../results/go.json.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	gojwt "github.com/golang-jwt/jwt/v5"
	obsigil "obsigil.org/go/obsigil"
)

// Pinned inputs (PROTOCOL.md "Keys" and "Claim profiles").
const (
	pinnedTid = "01920000-0000-7000-8000-000000000000"
	pinnedExp = int64(4_000_000_000)
	audience  = "invoice-api"
	// pinnedNow is the verification clock, pinned where the API
	// allows so expiry checks are deterministic (well before exp).
	pinnedNow = int64(1_750_000_000)
)

var (
	obsigilKey = bytes.Repeat([]byte{0x2a}, 64)
	hs256Key   = bytes.Repeat([]byte{0x2a}, 32)
	jweCEK     = bytes.Repeat([]byte{0x2a}, 32)
	pinnedTime = time.Unix(pinnedNow, 0)
)

// profile is one pinned claim profile. Reserved obsigil fields map
// to JWT registered claims (tid<->jti, exp, sub, aud, iss);
// app claims are carried verbatim.
type profile struct {
	name string
	sub  string
	aud  []string
	iss  string
	app  map[string]any
}

var profiles = []profile{
	{name: "minimal"},
	{
		name: "typical",
		sub:  "user-42",
		aud:  []string{audience},
		app:  map[string]any{"scope": "read:invoices"},
	},
	{
		name: "heavy",
		sub:  "user-42",
		aud:  []string{audience},
		iss:  "auth.example",
		app: map[string]any{
			"scope":  "read:invoices",
			"tenant": "acme-corp",
			"plan":   "enterprise",
			"roles":  []string{"admin", "billing", "reports", "audit", "support"},
			"region": "eu-central-1",
			"features": map[string]any{
				"beta": true, "sso": true, "scim": false,
			},
			"quota": 250000,
		},
	},
}

// --- obsigil-siv ---

func mintObsigil(p profile) string {
	tok, err := obsigil.Mint(obsigil.MintInput{
		Clauses:         p.app,
		MandateKeyBytes: obsigilKey,
		Exp:             pinnedExp,
		Tid:             pinnedTid,
		Sub:             p.sub,
		Aud:             p.aud,
		Iss:             p.iss,
	})
	if err != nil {
		panic(err)
	}
	return tok
}

func verifyObsigil(tok string) {
	clauses, err := obsigil.Clauses(tok, obsigil.VerifyPolicy{
		KeysBytes: [][]byte{obsigilKey},
		Audience:  audience,
		Now:       pinnedNow,
	})
	if err != nil {
		panic(err)
	}
	if sub, _ := obsigil.Sub(clauses); sub != "user-42" {
		panic("obsigil: wrong claims")
	}
}

// --- jwt-hs256 ---

func hs256Claims(p profile) gojwt.MapClaims {
	claims := gojwt.MapClaims{"jti": pinnedTid, "exp": pinnedExp}
	if p.sub != "" {
		claims["sub"] = p.sub
	}
	if p.aud != nil {
		claims["aud"] = p.aud
	}
	if p.iss != "" {
		claims["iss"] = p.iss
	}
	for k, v := range p.app {
		claims[k] = v
	}
	return claims
}

func mintHS256(p profile) string {
	tok, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, hs256Claims(p)).
		SignedString(hs256Key)
	if err != nil {
		panic(err)
	}
	return tok
}

func verifyHS256(tok string) {
	parsed, err := gojwt.Parse(tok,
		func(*gojwt.Token) (any, error) { return hs256Key, nil },
		gojwt.WithValidMethods([]string{"HS256"}),
		gojwt.WithAudience(audience),
		gojwt.WithExpirationRequired(),
		gojwt.WithTimeFunc(func() time.Time { return pinnedTime }),
	)
	if err != nil {
		panic(err)
	}
	claims, ok := parsed.Claims.(gojwt.MapClaims)
	if !ok || !parsed.Valid || claims["sub"] != "user-42" {
		panic("jwt: wrong claims")
	}
}

// --- jwe-a256gcm ---

// newJWEEncrypter uses dir + A256GCM with the algorithm-defined
// minimum header {"alg":"dir","enc":"A256GCM"} — matching what
// jwcrypto (python) and jose (ts) emit, so JWE sizes are comparable
// across the language harnesses.
func newJWEEncrypter() jose.Encrypter {
	enc, err := jose.NewEncrypter(
		jose.A256GCM,
		jose.Recipient{Algorithm: jose.DIRECT, Key: jweCEK},
		nil,
	)
	if err != nil {
		panic(err)
	}
	return enc
}

func mintJWE(enc jose.Encrypter, p profile) string {
	expiry := josejwt.NumericDate(pinnedExp)
	registered := josejwt.Claims{ID: pinnedTid, Expiry: &expiry}
	if p.sub != "" {
		registered.Subject = p.sub
	}
	if p.aud != nil {
		registered.Audience = josejwt.Audience(p.aud)
	}
	if p.iss != "" {
		registered.Issuer = p.iss
	}
	builder := josejwt.Encrypted(enc).Claims(registered)
	if p.app != nil {
		builder = builder.Claims(p.app)
	}
	tok, err := builder.Serialize()
	if err != nil {
		panic(err)
	}
	return tok
}

func verifyJWE(tok string) {
	parsed, err := josejwt.ParseEncrypted(tok,
		[]jose.KeyAlgorithm{jose.DIRECT},
		[]jose.ContentEncryption{jose.A256GCM},
	)
	if err != nil {
		panic(err)
	}
	var registered josejwt.Claims
	var app map[string]any
	if err := parsed.Claims(jweCEK, &registered, &app); err != nil {
		panic(err)
	}
	if err := registered.ValidateWithLeeway(josejwt.Expected{
		AnyAudience: josejwt.Audience{audience},
		Time:        pinnedTime,
	}, 0); err != nil {
		panic(err)
	}
	if registered.Subject != "user-42" || app["scope"] != "read:invoices" {
		panic("jwe: wrong claims")
	}
}

// --- measurement protocol ---

// sink defeats dead-code elimination in the timed loops.
var sink int

// bench runs f single-threaded per PROTOCOL.md: warm up >= 0.5 s,
// then measure >= 2 s; ops_per_sec = iterations / elapsed. The
// deadline is checked every 32 iterations so clock reads stay
// negligible against the microsecond-scale ops.
func bench(f func()) float64 {
	for deadline := time.Now().Add(500 * time.Millisecond); time.Now().Before(deadline); {
		f()
	}
	start := time.Now()
	iters := 0
	for {
		for i := 0; i < 32; i++ {
			f()
		}
		iters += 32
		if time.Since(start) >= 2*time.Second {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	return float64(iters) / elapsed
}

// modeLen mints n tokens and returns the modal length (smallest
// length on a tie), for formats with a random component (JWE IV).
func modeLen(mint func() string, n int) int {
	counts := map[int]int{}
	for i := 0; i < n; i++ {
		counts[len(mint())]++
	}
	best, bestCount := 0, 0
	for length, count := range counts {
		if count > bestCount || (count == bestCount && length < best) {
			best, bestCount = length, count
		}
	}
	return best
}

// --- output ---

type result struct {
	Format     string  `json:"format"`
	Profile    string  `json:"profile"`
	Op         string  `json:"op"`
	OpsPerSec  float64 `json:"ops_per_sec,omitempty"`
	TokenChars int     `json:"token_chars,omitempty"`
}

type report struct {
	Language string            `json:"language"`
	Versions map[string]string `json:"versions"`
	CPU      string            `json:"cpu"`
	Results  []result          `json:"results"`
}

// versions maps the three libraries' resolved go.mod versions
// (from the embedded build info) to short names.
func versions() map[string]string {
	shortNames := map[string]string{
		"obsigil.org/go":                "obsigil",
		"github.com/golang-jwt/jwt/v5":  "golang-jwt/jwt",
		"github.com/go-jose/go-jose/v4": "go-jose",
	}
	out := map[string]string{}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		panic("no build info")
	}
	out["go"] = strings.TrimPrefix(info.GoVersion, "go")
	for _, dep := range info.Deps {
		if name, wanted := shortNames[dep.Path]; wanted {
			out[name] = strings.TrimPrefix(dep.Version, "v")
		}
	}
	return out
}

func cpuModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		panic(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "model name") {
			_, value, found := strings.Cut(line, ":")
			if found {
				return strings.TrimSpace(value)
			}
		}
	}
	panic("no model name in /proc/cpuinfo")
}

func main() {
	jweEnc := newJWEEncrypter()

	type format struct {
		id     string
		mint   func(profile) string
		verify func(string)
		random bool // random component: size is the mode of 32 mints
	}
	formats := []format{
		{"obsigil-siv", mintObsigil, verifyObsigil, false},
		{"jwt-hs256", mintHS256, verifyHS256, false},
		{"jwe-a256gcm", func(p profile) string { return mintJWE(jweEnc, p) }, verifyJWE, true},
	}

	var typical profile
	for _, p := range profiles {
		if p.name == "typical" {
			typical = p
		}
	}

	var results []result
	for _, f := range formats {
		// Sizes: every profile, pinned tid/jti.
		for _, p := range profiles {
			chars := len(f.mint(p))
			if f.random {
				chars = modeLen(func() string { return f.mint(p) }, 32)
			}
			results = append(results, result{
				Format: f.id, Profile: p.name, Op: "size", TokenChars: chars,
			})
			fmt.Printf("%-12s %-8s size    %d chars\n", f.id, p.name, chars)
		}

		// Throughput: typical profile only.
		mintOps := bench(func() { sink += len(f.mint(typical)) })
		results = append(results, result{
			Format: f.id, Profile: "typical", Op: "mint", OpsPerSec: mintOps,
		})
		fmt.Printf("%-12s %-8s mint    %.1f ops/s\n", f.id, "typical", mintOps)

		tok := f.mint(typical)
		f.verify(tok) // sanity: must pass before the loop
		verifyOps := bench(func() { f.verify(tok); sink++ })
		results = append(results, result{
			Format: f.id, Profile: "typical", Op: "verify", OpsPerSec: verifyOps,
		})
		fmt.Printf("%-12s %-8s verify  %.1f ops/s\n", f.id, "typical", verifyOps)
	}

	out := report{
		Language: "go",
		Versions: versions(),
		CPU:      cpuModel(),
		Results:  results,
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile("../results/go.json", encoded, 0o644); err != nil {
		panic(err)
	}
	fmt.Println("wrote ../results/go.json")
	_ = sink
}
