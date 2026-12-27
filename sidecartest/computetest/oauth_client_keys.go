// A client of the fake issuer that signs its token requests in place of sending a secret: private_key_jwt with RS256 (RFC
// 7523 §2.2 and §3, OpenID Connect Core 1.0 §9), as a company's provider takes one whose public keys its admin gave it.
//
// The strict mode's metadata names the method. A client has either a secret or keys, and one with keys gets in with nothing
// else. Each assertion is taken once, by its jti.

package computetest

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const (
	// RFC 7523 §2.2's name of a signed assertion, a token request's client_assertion_type.
	FakeOauthClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// The longest an assertion may still be good for when it comes: providers refuse one of hours.
	fakeOauthAssertionMaxLife = 10 * time.Minute
	// How far ahead of the fake's clock an assertion's iat may be.
	fakeOauthAssertionSkew = time.Minute
	fakeOauthKeyMinBits    = 2048
)

// The public RSA keys of a JWK set (RFC 7517 §5) by their key ids, read as a provider reads the one it is given. A set
// with a private member is refused: nobody gives a provider that.
func ParseFakeOauthKeys(set []byte) (map[string]*rsa.PublicKey, error) {
	parsed := &struct {
		Keys []map[string]any `json:"keys"`
	}{}
	if err := json.Unmarshal(set, parsed); err != nil {
		return nil, fmt.Errorf("%w: a JWK set: %w", ErrFakeOauthArgs, err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, key := range parsed.Keys {
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
			if _, ok := key[private]; ok {
				return nil, fmt.Errorf("%w: a JWK set with a private key", ErrFakeOauthArgs)
			}
		}
		text := func(name string) string {
			value, _ := key[name].(string)
			return value
		}
		modulus, modulusErr := base64.RawURLEncoding.DecodeString(text("n"))
		exponent, exponentErr := base64.RawURLEncoding.DecodeString(text("e"))
		if text("kty") != "RSA" || text("kid") == "" || modulusErr != nil || exponentErr != nil || len(exponent) == 0 || 4 < len(exponent) {
			return nil, fmt.Errorf("%w: a JWK set of anything but RSA keys with their ids", ErrFakeOauthArgs)
		}
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(new(big.Int).SetBytes(exponent).Int64())}
		if _, ok := keys[text("kid")]; ok || public.N.BitLen() < fakeOauthKeyMinBits {
			return nil, fmt.Errorf("%w: a JWK set with a key twice, or one below %d bits", ErrFakeOauthArgs, fakeOauthKeyMinBits)
		}
		keys[text("kid")] = public
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: a JWK set without a key", ErrFakeOauthArgs)
	}
	return keys, nil
}

// The company gives the client's page other keys, and those before open nothing any more.
func (self *FakeOauthIssuer) ChangeKeys(clientId string, keys map[string]*rsa.PublicKey) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client, ok := self.clients[clientId]
	if !ok || len(client.args.Keys) == 0 || len(keys) == 0 {
		return fmt.Errorf("%w: a client with keys, and other ones", ErrFakeOauthArgs)
	}
	changed := *client
	changed.args.Keys = maps.Clone(keys)
	self.clients[clientId] = &changed
	return nil
}

// Takes the assertion of a token request of client's, once.
func (self *FakeOauthIssuer) takeAssertionWithLock(client *fakeOauthClient, form url.Values) error {
	if form.Get("client_assertion_type") != FakeOauthClientAssertionType || form.Has("client_secret") {
		return errors.New("the client signs its requests, and sends no secret")
	}
	parts := strings.Split(form.Get("client_assertion"), ".")
	if len(parts) != 3 {
		return errors.New("no assertion")
	}
	header := &struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{}
	claims := &struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Jti string `json:"jti"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{}
	for i, value := range []any{header, claims} {
		decoded, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return err
		}
		if err := json.Unmarshal(decoded, value); err != nil {
			return err
		}
	}
	key, ok := client.args.Keys[header.Kid]
	if !ok || header.Alg != "RS256" {
		return errors.New("a key that the client doesn't have here, or another algorithm")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return err
	}
	now, ends := self.now(), time.Unix(claims.Exp, 0)
	switch {
	case claims.Iss != client.args.Id || claims.Sub != client.args.Id:
		return errors.New("an assertion of another client")
	case claims.Aud != self.endpointUrl(FakeOauthEndpointToken, "") && claims.Aud != self.Issuer():
		return errors.New("an assertion for another provider")
	case !now.Before(ends) || now.Add(fakeOauthAssertionMaxLife).Before(ends) || now.Add(fakeOauthAssertionSkew).Before(time.Unix(claims.Iat, 0)):
		return errors.New("an assertion outside its time")
	case claims.Jti == "" || self.assertionIds[claims.Jti]:
		return errors.New("an assertion that came before")
	}
	self.assertionIds[claims.Jti] = true
	return nil
}
