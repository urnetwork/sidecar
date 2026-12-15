//go:build !ios_extension

// The two-key JWS (token_pair.go; D-TEAM-43): a pair's signature verifies only with both halves, either one true and
// the other false refusing; a jwk reads to its pair only under its own thumbprint's kid; the thumbprint is the two
// RFC 7638 hashes' hash, computed here apart from the encoder. The test keys: RSA-3072 keys, made once each and handed
// out in turn, since one takes a large part of a second, and a fixed pair for the fuzz seeds.

package sidecar

import (
	"crypto/mldsa"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

var testTokenPairRsaKeys [8]func() *rsa.PrivateKey
var testTokenPairRsaKeyNext atomic.Uint32

func init() {
	for i := range testTokenPairRsaKeys {
		testTokenPairRsaKeys[i] = sync.OnceValue(func() *rsa.PrivateKey {
			key, err := rsa.GenerateKey(cryptorand.Reader, tokenPairRsaBitCount)
			if err != nil {
				panic(err)
			}
			return key
		})
	}
}

// A test pair: one of eight RSA keys in turn, so eight in a row are distinct, and a new ML-DSA-65 key.
func newTestTokenPairKey(t testing.TB) *TokenPairPrivateKey {
	t.Helper()
	rsaKey := testTokenPairRsaKeys[int(testTokenPairRsaKeyNext.Add(1))%len(testTokenPairRsaKeys)]()
	mlDsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return &TokenPairPrivateKey{Rsa: rsaKey, MlDsa: mlDsaKey}
}

// A test-only RSA-3072 key, fixed so a fuzz seed signed in one run verifies in the next (connect/CODESTYLE.md's
// randomness rule: a deterministic key belongs only in a test).
const testTokenPairFixedRsaPem = `
-----BEGIN PRIVATE KEY-----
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
bXojHZNOQbtfCMETsKXAbEZN
-----END PRIVATE KEY-----
`

// The fixed pair: the RSA key above and the ML-DSA-65 key of seed 1, 2, ..., 32.
func testTokenPairFixedKey(t testing.TB) *TokenPairPrivateKey {
	t.Helper()
	block, _ := pem.Decode([]byte(strings.TrimSpace(testTokenPairFixedRsaPem)))
	if block == nil {
		t.Fatal("no pem block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	mlDsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return &TokenPairPrivateKey{Rsa: parsed.(*rsa.PrivateKey), MlDsa: mlDsaKey}
}

// Both halves must verify: a signature whose RSA half is another key's, or whose ML-DSA half is, refuses, as does
// one of another length or under another pair.
func TestTokenPairNeedsBothSignatures(t *testing.T) {
	key := newTestTokenPairKey(t)
	other := newTestTokenPairKey(t)
	input := []byte("eyJhbGciOiJQUzI1NitNTC1EU0EtNjUifQ.eyJzdWIiOiJ4In0")
	signature, err := SignTokenPair(key, input)
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != TokenPairSignatureByteCount {
		t.Fatalf("a signature of %d bytes", len(signature))
	}
	if err := VerifyTokenPair(key.Public(), input, signature); err != nil {
		t.Fatalf("the pair's own signature: %v", err)
	}
	otherSignature, err := SignTokenPair(other, input)
	if err != nil {
		t.Fatal(err)
	}
	rsaFalse := append(append([]byte{}, otherSignature[:tokenPairRsaSignatureByteCount]...), signature[tokenPairRsaSignatureByteCount:]...)
	mlDsaFalse := append(append([]byte{}, signature[:tokenPairRsaSignatureByteCount]...), otherSignature[tokenPairRsaSignatureByteCount:]...)
	flipped := append([]byte{}, signature...)
	flipped[len(flipped)-1] ^= 0x01
	cases := []struct {
		name      string
		key       *TokenPairPublicKey
		input     []byte
		signature []byte
	}{
		{name: "the RSA half false, the ML-DSA half true", key: key.Public(), input: input, signature: rsaFalse},
		{name: "the RSA half true, the ML-DSA half false", key: key.Public(), input: input, signature: mlDsaFalse},
		{name: "a bit of the ML-DSA half flipped", key: key.Public(), input: input, signature: flipped},
		{name: "the RSA half alone", key: key.Public(), input: input, signature: signature[:tokenPairRsaSignatureByteCount]},
		{name: "the ML-DSA half alone", key: key.Public(), input: input, signature: signature[tokenPairRsaSignatureByteCount:]},
		{name: "a byte more", key: key.Public(), input: input, signature: append(append([]byte{}, signature...), 0)},
		{name: "another pair", key: other.Public(), input: input, signature: signature},
		{name: "another input", key: key.Public(), input: append(append([]byte{}, input...), 'x'), signature: signature},
		{name: "no key", key: nil, input: input, signature: signature},
	}
	for _, c := range cases {
		if err := VerifyTokenPair(c.key, c.input, c.signature); !errors.Is(err, ErrTokenPairSignature) {
			t.Errorf("%s: answered %v", c.name, err)
		}
	}
}

// The thumbprint is sha256 of the RSA key's RFC 7638 hash and the AKP key's, computed here from a jwk's JSON members.
func TestTokenPairThumbprintIsTheTwoKeysHashes(t *testing.T) {
	key := newTestTokenPairKey(t)
	jwk, err := NewTokenPairJwk("x", key.Public())
	if err != nil {
		t.Fatal(err)
	}
	canonical := func(members map[string]string) []byte {
		// json.Marshal sorts a map's keys, which is RFC 7638's order
		encoded, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	rsaHash := sha256.Sum256(canonical(map[string]string{"kty": "RSA", "n": jwk.N, "e": jwk.E}))
	mlDsaHash := sha256.Sum256(canonical(map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "pub": jwk.Pub}))
	sum := sha256.Sum256(append(rsaHash[:], mlDsaHash[:]...))
	thumbprint, err := TokenPairThumbprint(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if thumbprint != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("the thumbprint %s is not the two hashes' hash", thumbprint)
	}
	if jwk.E != "AQAB" || len(jwk.N) != 512 {
		t.Fatalf("the jwk's e %s and n of %d characters", jwk.E, len(jwk.N))
	}
	small, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TokenPairThumbprint(&TokenPairPublicKey{Rsa: &small.PublicKey, MlDsa: key.MlDsa.PublicKey()}); !errors.Is(err, ErrTokenPairKey) {
		t.Fatalf("an RSA-2048 key got a thumbprint: %v", err)
	}
	mlDsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TokenPairThumbprint(&TokenPairPublicKey{Rsa: &key.Rsa.PublicKey, MlDsa: mlDsa44.PublicKey()}); !errors.Is(err, ErrTokenPairKey) {
		t.Fatalf("an ML-DSA-44 key got a thumbprint: %v", err)
	}
}

// A jwk reads to its pair under its own thumbprint's kid alone; every other form refuses.
func TestTokenPairJwkReadsOnlyAPair(t *testing.T) {
	key := newTestTokenPairKey(t)
	other := newTestTokenPairKey(t)
	thumbprint, err := TokenPairThumbprint(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := NewTokenPairJwk("svc-"+thumbprint, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	read, err := jwk.PublicKey("svc-")
	if err != nil {
		t.Fatal(err)
	}
	if !read.Rsa.Equal(&key.Rsa.PublicKey) || !read.MlDsa.Equal(key.MlDsa.PublicKey()) {
		t.Fatal("the jwk read to another pair")
	}
	otherJwk, err := NewTokenPairJwk("x", other.Public())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(jwk *TokenPairJwk){
		"another set's prefix":     func(jwk *TokenPairJwk) { jwk.Kid = "chg-" + thumbprint },
		"another pair's ML-DSA":    func(jwk *TokenPairJwk) { jwk.Pub = otherJwk.Pub },
		"another pair's RSA":       func(jwk *TokenPairJwk) { jwk.N = otherJwk.N },
		"alg ES256":                func(jwk *TokenPairJwk) { jwk.Alg = "ES256" },
		"alg PS256":                func(jwk *TokenPairJwk) { jwk.Alg = "PS256" },
		"kty EC":                   func(jwk *TokenPairJwk) { jwk.Kty = "EC" },
		"a curve":                  func(jwk *TokenPairJwk) { jwk.Crv = "P-256" },
		"use enc":                  func(jwk *TokenPairJwk) { jwk.Use = "enc" },
		"exponent 3":               func(jwk *TokenPairJwk) { jwk.E = "Aw" },
		"no ML-DSA key":            func(jwk *TokenPairJwk) { jwk.Pub = "" },
		"a short ML-DSA key":       func(jwk *TokenPairJwk) { jwk.Pub = jwk.Pub[:100] },
		"a padded modulus":         func(jwk *TokenPairJwk) { jwk.N = jwk.N + "=" },
		"a modulus with a leading": func(jwk *TokenPairJwk) { jwk.N = "AA" + jwk.N },
	}
	for name, change := range cases {
		changed := *jwk
		change(&changed)
		if read, err := changed.PublicKey("svc-"); read != nil || !errors.Is(err, ErrTokenPairKey) {
			t.Errorf("%s: answered %v, %v", name, read, err)
		}
	}
}
