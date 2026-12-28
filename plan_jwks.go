//go:build !ios_extension && !sidecar_http

// The signature on a company's ID token (OpenID Connect Core 1.0 section 3.1.3.7; RFC 7515, 7517 and 7518): who signed
// in decides which account a plan's login is for, so the token counts only under a key that the company publishes at
// the address its own metadata names, on the plan's signed hosts. OpenAI signs with RS256 and xAI with ES256; no other
// algorithm is taken, and none by the token's own word alone: the key names its kind too.

package sidecar

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
)

// The algorithms and key kinds taken: identifiers.
const (
	planJwsRs256 = "RS256"
	planJwsEs256 = "ES256"
	planJwkRsa   = "RSA"
	planJwkEc    = "EC"
	planJwkP256  = "P-256"
	planJwkSign  = "sig"
	// half an ES256 signature, and a coordinate of its key
	planEs256PartByteCount = 32
	// an RSA key's bits, at least and at most
	planRsaMinBitCount = 2048
	planRsaMaxBitCount = 8192
)

// The ID token's signature did not hold, or no key of the company's could be read. Its text names no value.
var ErrPlanIdTokenSignature = errors.New("plans: the company's sign-in answer is not signed by a key it publishes")

// One key of a company's set.
type planJwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// The keys at the address the company's metadata names, which planDiscover held to the plan's signed hosts.
func (self *planSigninStart) keys(ctx context.Context, signin *PlanSignin) ([]planJwk, error) {
	body, status, err := planGet(ctx, self.doer, self.discovery.JwksUri, signin.settings, signin.oauth(), signin.clock)
	if err != nil || status != http.StatusOK {
		return nil, planRefusal(PlanCodeUnreachable, self.definition.Id, err, "the company's signing keys did not arrive")
	}
	set := struct {
		Keys []planJwk `json:"keys"`
	}{}
	if json.Unmarshal(body, &set) != nil {
		return nil, ErrPlanIdTokenSignature
	}
	return set.Keys, nil
}

// Whether raw, a compact JWS, is signed by the one of keys its header names.
func planVerifyIdToken(raw string, keys []planJwk) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ErrPlanIdTokenSignature
	}
	header := struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}{}
	headerJson, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(headerJson, &header) != nil || header.Crit != nil {
		return fmt.Errorf("%w: a header that does not read", ErrPlanIdTokenSignature)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return ErrPlanIdTokenSignature
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	for _, key := range keys {
		if key.Kid != header.Kid || key.Use != "" && key.Use != planJwkSign || key.Alg != "" && key.Alg != header.Alg {
			continue
		}
		switch {
		case header.Alg == planJwsRs256 && key.Kty == planJwkRsa:
			if public := key.rsa(); public != nil && rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) == nil {
				return nil
			}
		case header.Alg == planJwsEs256 && key.Kty == planJwkEc:
			if public := key.p256(); public != nil && len(signature) == 2*planEs256PartByteCount && ecdsa.Verify(public, digest[:],
				new(big.Int).SetBytes(signature[:planEs256PartByteCount]), new(big.Int).SetBytes(signature[planEs256PartByteCount:])) {
				return nil
			}
		}
	}
	return ErrPlanIdTokenSignature
}

// The RSA key, nil for one that does not read or is too weak or too long to use.
func (self *planJwk) rsa() *rsa.PublicKey {
	modulus, err := base64.RawURLEncoding.DecodeString(self.N)
	if err != nil {
		return nil
	}
	exponent, err := base64.RawURLEncoding.DecodeString(self.E)
	if err != nil || len(exponent) == 0 || 4 < len(exponent) {
		return nil
	}
	n, e := new(big.Int).SetBytes(modulus), new(big.Int).SetBytes(exponent).Int64()
	if n.BitLen() < planRsaMinBitCount || planRsaMaxBitCount < n.BitLen() || e < 3 || e%2 == 0 || 1<<31 <= e {
		return nil
	}
	return &rsa.PublicKey{N: n, E: int(e)}
}

// The P-256 key, nil for one that does not read or is not on the curve.
func (self *planJwk) p256() *ecdsa.PublicKey {
	x, xErr := base64.RawURLEncoding.DecodeString(self.X)
	y, yErr := base64.RawURLEncoding.DecodeString(self.Y)
	if self.Crv != planJwkP256 || xErr != nil || yErr != nil || len(x) != planEs256PartByteCount || len(y) != planEs256PartByteCount {
		return nil
	}
	point := append(append([]byte{4}, x...), y...)
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil
	}
	return public
}
