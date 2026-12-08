// The two-key JWS of api's tokens (§7.8, D-TEAM-43; owner decision 821's answer 3), as sidecar's own readers check
// it: the TLS front's edge-login ID tokens (tls_edge_login.go), the visitors' charge grants (tls_charge_grant.go), and,
// through the host's check, the rev/ objects (config_rev.go). server/oauth signs them (keys.go's signingMethodPair);
// this is the same format read without a JWT library:
//
//   - each kid names a pair, an RSA-3072 key (exponent 65537) and an ML-DSA-65 key (FIPS 204), its prefix the key
//     set's and the rest TokenPairThumbprint's, so a kid is derived from its keys rather than assigned;
//   - a token is a compact JWS whose protected alg is PS256+ML-DSA-65, the only alg taken, and whose signature is the
//     RSA-PSS (SHA-256, salt the hash's length) signature, 384 bytes, followed by the ML-DSA-65 one, 3,309 bytes, both
//     over the JWS signing input; both must verify, and a signature of any other length refuses;
//   - a key set's jwk of a pair is the RSA key's (kty RSA, n, e) with alg PS256+ML-DSA-65 and the ML-DSA-65 public key
//     beside it in pub, as draft-ietf-cose-dilithium's AKP key names it.
//
// Nothing here logs a token, a claim or a key.

package sidecar

import (
	"crypto"
	"crypto/mldsa"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
)

// Identifiers of the format.
const (
	// The protected alg of every token a pair signs.
	TokenPairAlg = "PS256+ML-DSA-65"
	// The jwk alg of an ML-DSA-65 key (draft-ietf-cose-dilithium), which a pair's thumbprint hashes.
	tokenPairMlDsaAlg = "ML-DSA-65"
	// The pair's RSA modulus.
	tokenPairRsaBitCount = 3072
	// The pair's RSA exponent.
	tokenPairRsaExponent = 65537
	// An RSA-3072 signature.
	tokenPairRsaSignatureByteCount = tokenPairRsaBitCount / 8
	// An ML-DSA-65 signature (FIPS 204).
	tokenPairMlDsaSignatureByteCount = 3309
	// An ML-DSA-65 public key (FIPS 204).
	tokenPairMlDsaPublicKeyByteCount = 1952
	// A pair's JWS signature: the RSA one, then the ML-DSA one.
	TokenPairSignatureByteCount = tokenPairRsaSignatureByteCount + tokenPairMlDsaSignatureByteCount
)

var (
	// A key that is not a pair's: an RSA key of another size or exponent, or an ML-DSA key of other parameters.
	ErrTokenPairKey = errors.New("not an RSA-3072 and ML-DSA-65 pair")
	// A signature that does not verify under the pair, either half, or is not the two's length.
	ErrTokenPairSignature = errors.New("the pair's signature does not verify")
)

// The public half of a pair, as a verifier holds it under its kid.
type TokenPairPublicKey struct {
	Rsa   *rsa.PublicKey
	MlDsa *mldsa.PublicKey
}

// A pair's private keys, as a signer holds them. What api's issuer and tests sign with.
type TokenPairPrivateKey struct {
	Rsa   *rsa.PrivateKey
	MlDsa *mldsa.PrivateKey
}

// The public half.
func (self *TokenPairPrivateKey) Public() *TokenPairPublicKey {
	if self == nil || self.Rsa == nil || self.MlDsa == nil {
		return nil
	}
	return &TokenPairPublicKey{Rsa: &self.Rsa.PublicKey, MlDsa: self.MlDsa.PublicKey()}
}

// Whether the keys are a pair's: RSA-3072 with exponent 65537, and ML-DSA-65.
func (self *TokenPairPublicKey) validate() error {
	if self == nil || self.Rsa == nil || self.MlDsa == nil || self.Rsa.N == nil ||
		self.Rsa.N.BitLen() != tokenPairRsaBitCount || self.Rsa.E != tokenPairRsaExponent ||
		self.MlDsa.Parameters() != mldsa.MLDSA65() {
		return ErrTokenPairKey
	}
	return nil
}

// The base64url of n and e as a jwk writes them, and the ML-DSA key's.
func (self *TokenPairPublicKey) jwkMembers() (n string, e string, pub string) {
	n = base64.RawURLEncoding.EncodeToString(self.Rsa.N.Bytes())
	e = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(self.Rsa.E)).Bytes())
	pub = base64.RawURLEncoding.EncodeToString(self.MlDsa.Bytes())
	return
}

// A pair's thumbprint, which follows a key set's prefix in its kid: base64url(sha256(a || b)), a the RFC 7638
// thumbprint of the RSA key ({"e","kty":"RSA","n"}) and b that of the ML-DSA-65 key as an AKP jwk
// ({"alg":"ML-DSA-65","kty":"AKP","pub"}), each the raw SHA-256 of its canonical JSON, its members in order and no
// whitespace. server/oauth's SignerPairKid and warpctl's oauth keygen derive the same.
func TokenPairThumbprint(publicKey *TokenPairPublicKey) (string, error) {
	if err := publicKey.validate(); err != nil {
		return "", err
	}
	n, e, pub := publicKey.jwkMembers()
	// the member order here is normative, not stylistic
	rsaThumbprint := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	mlDsaThumbprint := sha256.Sum256([]byte(`{"alg":"` + tokenPairMlDsaAlg + `","kty":"AKP","pub":"` + pub + `"}`))
	sum := sha256.Sum256(append(rsaThumbprint[:], mlDsaThumbprint[:]...))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// One key of a key set document as api publishes it (server/oauth's Jwk). Members of other forms are kept to refuse
// them.
type TokenPairJwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Pub string `json:"pub,omitempty"`
}

// The jwk of a pair under kid.
func NewTokenPairJwk(kid string, publicKey *TokenPairPublicKey) (*TokenPairJwk, error) {
	if err := publicKey.validate(); err != nil {
		return nil, err
	}
	n, e, pub := publicKey.jwkMembers()
	return &TokenPairJwk{Kty: "RSA", Kid: kid, Alg: TokenPairAlg, Use: "sig", N: n, E: e, Pub: pub}, nil
}

// The pair a jwk holds, once its kid is kidPrefix and the pair's thumbprint: kty RSA, alg PS256+ML-DSA-65, use sig or
// none, an RSA-3072 modulus with exponent 65537 and a 1,952-byte ML-DSA-65 key, in base64url with no padding. Any
// other jwk, an ES256 key among them, refuses with ErrTokenPairKey.
func (self *TokenPairJwk) PublicKey(kidPrefix string) (*TokenPairPublicKey, error) {
	if self == nil || self.Kty != "RSA" || self.Alg != TokenPairAlg || (self.Use != "" && self.Use != "sig") ||
		self.Crv != "" || self.X != "" || self.Y != "" {
		return nil, ErrTokenPairKey
	}
	encoding := base64.RawURLEncoding.Strict()
	n, err := encoding.DecodeString(self.N)
	if err != nil || len(n) != tokenPairRsaBitCount/8 || n[0] == 0 {
		return nil, ErrTokenPairKey
	}
	e, err := encoding.DecodeString(self.E)
	if err != nil || len(e) == 0 || e[0] == 0 || new(big.Int).SetBytes(e).Cmp(big.NewInt(tokenPairRsaExponent)) != 0 {
		return nil, ErrTokenPairKey
	}
	pub, err := encoding.DecodeString(self.Pub)
	if err != nil || len(pub) != tokenPairMlDsaPublicKeyByteCount {
		return nil, ErrTokenPairKey
	}
	mlDsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	if err != nil {
		return nil, ErrTokenPairKey
	}
	publicKey := &TokenPairPublicKey{
		Rsa:   &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: tokenPairRsaExponent},
		MlDsa: mlDsaKey,
	}
	thumbprint, err := TokenPairThumbprint(publicKey)
	if err != nil {
		return nil, err
	}
	if self.Kid != kidPrefix+thumbprint {
		return nil, fmt.Errorf("%w: a kid is not its key's thumbprint", ErrTokenPairKey)
	}
	return publicKey, nil
}

// Whether signature, as a JWS carries it decoded, is the pair's over signingInput: its length the two's, and both
// halves verifying. Every failure is ErrTokenPairSignature.
func VerifyTokenPair(publicKey *TokenPairPublicKey, signingInput []byte, signature []byte) error {
	if publicKey.validate() != nil || len(signature) != TokenPairSignatureByteCount {
		return ErrTokenPairSignature
	}
	digest := sha256.Sum256(signingInput)
	rsaErr := rsa.VerifyPSS(publicKey.Rsa, crypto.SHA256, digest[:], signature[:tokenPairRsaSignatureByteCount],
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	mlDsaErr := mldsa.Verify(publicKey.MlDsa, signingInput, signature[tokenPairRsaSignatureByteCount:], nil)
	// both are checked whichever fails, so the time taken does not say which
	if rsaErr != nil || mlDsaErr != nil {
		return ErrTokenPairSignature
	}
	return nil
}

// The pair's signature over signingInput: the RSA-PSS one, then the ML-DSA-65 one.
func SignTokenPair(privateKey *TokenPairPrivateKey, signingInput []byte) ([]byte, error) {
	if err := privateKey.Public().validate(); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(signingInput)
	rsaSignature, err := rsa.SignPSS(cryptorand.Reader, privateKey.Rsa, crypto.SHA256, digest[:],
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	mlDsaSignature, err := privateKey.MlDsa.Sign(nil, signingInput, nil)
	if err != nil {
		return nil, err
	}
	if len(rsaSignature) != tokenPairRsaSignatureByteCount || len(mlDsaSignature) != tokenPairMlDsaSignatureByteCount {
		return nil, errors.New("a pair signature of the wrong length")
	}
	return append(rsaSignature, mlDsaSignature...), nil
}
