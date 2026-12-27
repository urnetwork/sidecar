// A client that signs its token requests gets in with a key that the provider has, once with each assertion, and with nothing
// else.

package computetest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func testOauthAssertion(t *testing.T, key *rsa.PrivateKey, keyId string, claims map[string]any) string {
	t.Helper()
	signed := ""
	for _, value := range []any{map[string]any{"alg": "RS256", "typ": "JWT", "kid": keyId}, claims} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if signed != "" {
			signed += "."
		}
		signed += base64.RawURLEncoding.EncodeToString(encoded)
	}
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func testOauthKeySet(t *testing.T, more map[string]any, keys map[string]*rsa.PrivateKey) []byte {
	t.Helper()
	rows := []map[string]any{}
	for keyId, key := range keys {
		row := map[string]any{"kty": "RSA", "kid": keyId, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}
		for name, value := range more {
			row[name] = value
		}
		rows = append(rows, row)
	}
	set, err := json.Marshal(map[string]any{"keys": rows})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestFakeIssuerTakesAClientsKeys(t *testing.T) {
	first, second := (*rsa.PrivateKey)(nil), (*rsa.PrivateKey)(nil)
	for _, key := range []**rsa.PrivateKey{&first, &second} {
		made, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		*key = made
	}
	keys, err := ParseFakeOauthKeys(testOauthKeySet(t, nil, map[string]*rsa.PrivateKey{"first": first}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFakeOauthKeys(testOauthKeySet(t, map[string]any{"d": "AQAB"}, map[string]*rsa.PrivateKey{"first": first})); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("a set with a private member answered %v", err)
	}
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict})
	const clientId = "signing-client"
	if err := issuer.AddClient(&FakeOauthClientArgs{Id: clientId, Platform: FakeOauthPlatformAny, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	ends := func(after time.Duration) int64 { return issuer.now().Add(after).Unix() }
	claims := func(jti string, more map[string]any) map[string]any {
		all := map[string]any{"iss": clientId, "sub": clientId, "aud": issuer.TokenEndpoint(), "jti": jti, "iat": ends(0), "exp": ends(5 * time.Minute)}
		for name, value := range more {
			all[name] = value
		}
		return all
	}
	// what comes of the client's authentication: a code that nobody made is refused after it
	ask := func(name string, assertion string, more url.Values, taken bool) {
		t.Helper()
		form := url.Values{"grant_type": {FakeOauthGrantAuthorizationCode}, "code": {"none"}, "client_id": {clientId}}
		if assertion != "" {
			form.Set("client_assertion_type", FakeOauthClientAssertionType)
			form.Set("client_assertion", assertion)
		}
		for field, values := range more {
			form[field] = values
		}
		status, body := testOauthPost(t, issuer, issuer.TokenEndpoint(), form)
		if (body["error"] != FakeOauthInvalidClient) != taken || !taken && status != http.StatusUnauthorized {
			t.Errorf("%s answered %d: %v", name, status, body)
		}
	}
	good := testOauthAssertion(t, first, "first", claims("1", nil))
	ask("no assertion", "", nil, false)
	ask("a secret", "", url.Values{"client_secret": {"synthetic"}}, false)
	ask("the client's key", good, nil, true)
	ask("the same assertion again", good, nil, false)
	ask("a key that isn't there", testOauthAssertion(t, second, "second", claims("2", nil)), nil, false)
	ask("another key by the id of one that is", testOauthAssertion(t, second, "first", claims("3", nil)), nil, false)
	ask("another provider's", testOauthAssertion(t, first, "first", claims("4", map[string]any{"aud": "https://other.example/token"})), nil, false)
	ask("another client's", testOauthAssertion(t, first, "first", claims("5", map[string]any{"sub": "other"})), nil, false)
	ask("one that ended", testOauthAssertion(t, first, "first", claims("6", map[string]any{"exp": ends(0)})), nil, false)
	ask("one that is good for an hour", testOauthAssertion(t, first, "first", claims("7", map[string]any{"exp": ends(time.Hour)})), nil, false)

	if keys, err = ParseFakeOauthKeys(testOauthKeySet(t, nil, map[string]*rsa.PrivateKey{"second": second})); err != nil {
		t.Fatal(err)
	}
	if err := issuer.ChangeKeys(clientId, keys); err != nil {
		t.Fatal(err)
	}
	ask("the key before", testOauthAssertion(t, first, "first", claims("8", nil)), nil, false)
	ask("the new key", testOauthAssertion(t, second, "second", claims("9", nil)), nil, true)
}
