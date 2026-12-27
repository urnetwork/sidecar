//go:build !ios_extension && !sidecar_http

// The signature on a company's ID token (plan_jwks.go), with keys made here.
package sidecar

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// The set's key for public.
func testPlanRsaJwk(kid string, public *rsa.PublicKey) planJwk {
	return planJwk{Kty: planJwkRsa, Kid: kid, Use: planJwkSign, Alg: planJwsRs256, N: base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes())}
}

func TestPlanIdTokenSignature(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	rsaKey, err := rsa.GenerateKey(rand.Reader, planRsaMinBitCount)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ecKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	ec := planJwk{Kty: planJwkEc, Kid: "e", Crv: planJwkP256, X: encode(point[1:33]), Y: encode(point[33:])}
	keys := []planJwk{testPlanRsaJwk("r", &rsaKey.PublicKey), ec}
	signed := func(header string, sign func(digest []byte) []byte) string {
		text := encode([]byte(header)) + "." + encode([]byte(`{"sub":"a"}`))
		digest := sha256.Sum256([]byte(text))
		return text + "." + encode(sign(digest[:]))
	}
	withRsa := func(digest []byte) []byte {
		signature, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	withEc := func(digest []byte) []byte {
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, digest)
		if err != nil {
			t.Fatal(err)
		}
		signature := make([]byte, 2*planEs256PartByteCount)
		r.FillBytes(signature[:planEs256PartByteCount])
		s.FillBytes(signature[planEs256PartByteCount:])
		return signature
	}
	rs256, es256 := signed(`{"alg":"RS256","kid":"r"}`, withRsa), signed(`{"alg":"ES256","kid":"e"}`, withEc)
	for _, raw := range []string{rs256, es256} {
		if err := planVerifyIdToken(raw, keys); err != nil {
			t.Fatalf("the company's own token: %v", err)
		}
	}
	parts := strings.Split(rs256, ".")
	otherUse, otherAlg, short, even := keys[0], keys[0], keys[0], keys[0]
	otherUse.Use, otherAlg.Alg, even.E = "enc", "RS512", encode([]byte{2})
	short.N = encode(rsaKey.N.Bytes()[:128])
	offCurve := ec
	offCurve.X = ec.Y
	for name, test := range map[string]struct {
		raw  string
		keys []planJwk
	}{
		"another person's claims": {raw: parts[0] + "." + encode([]byte(`{"sub":"b"}`)) + "." + parts[2], keys: keys},
		"no signature":            {raw: parts[0] + "." + parts[1] + ".", keys: keys},
		"two parts":               {raw: parts[0] + "." + parts[1], keys: keys},
		"no algorithm":            {raw: signed(`{"alg":"none","kid":"r"}`, func([]byte) []byte { return nil }), keys: keys},
		"the public key as a secret": {raw: signed(`{"alg":"HS256","kid":"r"}`, func(digest []byte) []byte {
			code := hmac.New(sha256.New, rsaKey.N.Bytes())
			code.Write(digest)
			return code.Sum(nil)
		}), keys: keys},
		"an unknown key":             {raw: signed(`{"alg":"RS256","kid":"x"}`, withRsa), keys: keys},
		"another key's name":         {raw: signed(`{"alg":"RS256","kid":"e"}`, withRsa), keys: keys},
		"another algorithm's name":   {raw: signed(`{"alg":"ES256","kid":"r"}`, withRsa), keys: keys},
		"a header it must know":      {raw: signed(`{"alg":"RS256","kid":"r","crit":["b64"],"b64":false}`, withRsa), keys: keys},
		"a key to encrypt with":      {raw: rs256, keys: []planJwk{otherUse}},
		"a key of another algorithm": {raw: rs256, keys: []planJwk{otherAlg}},
		"a key too short":            {raw: rs256, keys: []planJwk{short}},
		"an even exponent":           {raw: rs256, keys: []planJwk{even}},
		"a point off the curve":      {raw: es256, keys: []planJwk{offCurve}},
		"no keys":                    {raw: es256},
	} {
		if err := planVerifyIdToken(test.raw, test.keys); !errors.Is(err, ErrPlanIdTokenSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
