//go:build !ios_extension

// The TlsChargeGrant's one format (§7.8, §13.7; owner decisions 812 and 813): a grant api mints verifies at tlsedge,
// and every way a grant can be wrong is refused before a claim is used: its size, its JWS form, its header, its
// signature, its issuer and each claim's form, then its time. The key set takes oauth-jwks-chg.json as warpctl writes
// it and refuses any key that is not a chg- ES256 key named by its own thumbprint. The prefix check holds a visitor
// to the /32 or /64 the grant names, family by family, and the {tcr_} mark's key round-trips. Every address here is
// a documentation address and every name is under .example.

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"path"
	"strings"
	"testing"
	"time"
)

const testChargeGrantIssuer = "https://auth.root.example"

// A fixed clock reading every case checks against.
func testChargeGrantNow() time.Time {
	return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
}

// One chg- signing key and the set that verifies it.
type testChargeGrantSigner struct {
	privateKey *ecdsa.PrivateKey
	kid        string
	keys       *TlsChargeGrantKeys
}

// A fresh P-256 key, its kid and a set of its own under the test issuer.
func newTestChargeGrantSigner(t testing.TB) *testChargeGrantSigner {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := TlsChargeGrantKid(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewTlsChargeGrantKeys(testChargeGrantIssuer, map[string]*ecdsa.PublicKey{kid: &privateKey.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return &testChargeGrantSigner{privateKey: privateKey, kid: kid, keys: keys}
}

// Claims api would mint at now for a visitor at 192.0.2.10 on blog's 443.
func testChargeGrantClaims(now time.Time) *TlsChargeGrantClaims {
	clientId := NewId()
	return &TlsChargeGrantClaims{
		Issuer:            testChargeGrantIssuer,
		GrantId:           NewId(),
		UserId:            NewId(),
		NetworkId:         NewId(),
		ClientId:          &clientId,
		EndpointNetworkId: NewId(),
		Host:              "blog.a1b2c3d4e5.root.example",
		Port:              443,
		Prefix:            "192.0.2.10/32",
		VisitorPays:       TlsChargeVisitorPaysAsk,
		IssuedAt:          now.Unix(),
		ExpireAt:          now.Add(30 * 24 * time.Hour).Unix(),
	}
}

// claims as api mints them, under this key.
func (self *testChargeGrantSigner) sign(t testing.TB, claims *TlsChargeGrantClaims) string {
	t.Helper()
	grant, err := SignTlsChargeGrant(claims, self.kid, self.privateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

// A compact JWS of header and payload, each as given, signed with the signer's key: how a case builds a grant the
// minting path would refuse to.
func (self *testChargeGrantSigner) signRaw(t testing.TB, header []byte, payload []byte) string {
	t.Helper()
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(cryptorand.Reader, self.privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// The header api's minting writes for this key.
func (self *testChargeGrantSigner) header() []byte {
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": self.kid, "typ": "JWT"})
	return header
}

// The claims as a map, so a case can change or drop one member and sign the rest.
func testChargeGrantClaimsMap(t testing.TB, claims *TlsChargeGrantClaims) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]any{}
	if err := json.Unmarshal(encoded, &members); err != nil {
		t.Fatal(err)
	}
	return members
}

func TestTlsChargeGrantSignedVerifiesWithEveryClaim(t *testing.T) {
	signer := newTestChargeGrantSigner(t)
	now := testChargeGrantNow()
	claims := testChargeGrantClaims(now)
	grant := signer.sign(t, claims)
	verified, err := VerifyTlsChargeGrant(grant, signer.keys, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Issuer != claims.Issuer || verified.GrantId != claims.GrantId || verified.UserId != claims.UserId ||
		verified.NetworkId != claims.NetworkId || verified.ClientId == nil || *verified.ClientId != *claims.ClientId ||
		verified.EndpointNetworkId != claims.EndpointNetworkId || verified.Host != claims.Host || verified.Port != claims.Port ||
		verified.Prefix != claims.Prefix || verified.VisitorPays != claims.VisitorPays || verified.IssuedAt != claims.IssuedAt ||
		verified.ExpireAt != claims.ExpireAt {
		t.Fatalf("the claims did not come back as signed: %+v", verified)
	}
	if verified.Required() || !verified.ExpireTime().Equal(now.Add(30*24*time.Hour)) {
		t.Fatal("ask read as required, or the expiry moved")
	}
	// the claims' names on the wire are the plan's section 3
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(grant, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]json.RawMessage{}
	if err := json.Unmarshal(payload, &members); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"iss", "jti", "sub", "network_id", "ur_client_id", "endpoint_network_id", "host", "port", "prefix", "visitor_pays", "iat", "exp"} {
		if _, ok := members[name]; !ok {
			t.Errorf("no %s claim", name)
		}
	}
	if len(members) != 12 {
		t.Errorf("%d claims, not the format's 12", len(members))
	}
}

// A sign-in that held no client leaves ur_client_id out (tls-signin-plan-client-claim), and the grant still verifies.
func TestTlsChargeGrantWithoutAClientVerifies(t *testing.T) {
	signer := newTestChargeGrantSigner(t)
	now := testChargeGrantNow()
	claims := testChargeGrantClaims(now)
	claims.ClientId = nil
	claims.VisitorPays = TlsChargeVisitorPaysRequired
	grant := signer.sign(t, claims)
	if strings.Contains(grant, "ur_client_id") {
		t.Fatal("the grant names the claim in its encoding")
	}
	verified, err := VerifyTlsChargeGrant(grant, signer.keys, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if verified.ClientId != nil || !verified.Required() {
		t.Fatal("a client appeared, or required read as ask")
	}
}

// Every way the encoding, the header or the signature can be wrong is refused, each as ErrTlsChargeGrantRefused.
func TestTlsChargeGrantRefusesWhatDoesNotVerify(t *testing.T) {
	signer := newTestChargeGrantSigner(t)
	other := newTestChargeGrantSigner(t)
	now := testChargeGrantNow()
	claims := testChargeGrantClaims(now)
	grant := signer.sign(t, claims)
	parts := strings.Split(grant, ".")
	payload, _ := json.Marshal(claims)
	// the same claims with one byte more, so the signature no longer covers them
	changedPayload := append(bytes.Clone(payload[:len(payload)-1]), ' ', '}')
	flipped := []byte(parts[2])
	flipped[3] ^= 0x01
	cases := []struct {
		name  string
		grant string
		keys  *TlsChargeGrantKeys
	}{
		{name: "empty", grant: "", keys: signer.keys},
		{name: "two parts", grant: parts[0] + "." + parts[1], keys: signer.keys},
		{name: "four parts", grant: grant + ".x", keys: signer.keys},
		{name: "another key's set", grant: grant, keys: other.keys},
		{name: "no key set", grant: grant, keys: nil},
		{name: "a changed payload", grant: parts[0] + "." + base64.RawURLEncoding.EncodeToString(changedPayload) + "." + parts[2], keys: signer.keys},
		{name: "a changed signature", grant: parts[0] + "." + parts[1] + "." + string(flipped), keys: signer.keys},
		{name: "a short signature", grant: parts[0] + "." + parts[1] + "." + parts[2][:40], keys: signer.keys},
		{name: "a padded segment", grant: parts[0] + "=." + parts[1] + "." + parts[2], keys: signer.keys},
		{name: "alg none", grant: signer.signRaw(t, []byte(`{"alg":"none","kid":"`+signer.kid+`"}`), payload), keys: signer.keys},
		{name: "alg HS256", grant: signer.signRaw(t, []byte(`{"alg":"HS256","kid":"`+signer.kid+`"}`), payload), keys: signer.keys},
		{name: "an svc- kid", grant: signer.signRaw(t, []byte(`{"alg":"ES256","kid":"svc-`+strings.TrimPrefix(signer.kid, "chg-")+`"}`), payload), keys: signer.keys},
		{name: "a crit header", grant: signer.signRaw(t, []byte(`{"alg":"ES256","kid":"`+signer.kid+`","crit":["b64"],"b64":false}`), payload), keys: signer.keys},
		{name: "a header that is no object", grant: signer.signRaw(t, []byte(`["ES256"]`), payload), keys: signer.keys},
		{name: "a payload that is no object", grant: signer.signRaw(t, signer.header(), []byte(`"claims"`)), keys: signer.keys},
		{name: "past the size", grant: grant + strings.Repeat("A", 2*1024), keys: signer.keys},
	}
	for _, c := range cases {
		if claims, err := ParseTlsChargeGrant(c.grant, c.keys, nil); claims != nil || !errors.Is(err, ErrTlsChargeGrantRefused) {
			t.Errorf("%s: answered %v, %v", c.name, claims, err)
		}
	}
}

// Each claim's form: a grant whose signature verifies is still refused for one claim that is missing or wrong.
func TestTlsChargeGrantRefusesAClaimOutOfForm(t *testing.T) {
	signer := newTestChargeGrantSigner(t)
	now := testChargeGrantNow()
	claims := testChargeGrantClaims(now)
	cases := []struct {
		name   string
		change func(members map[string]any)
	}{
		{name: "another issuer", change: func(members map[string]any) { members["iss"] = "https://other.root.example" }},
		{name: "no issuer", change: func(members map[string]any) { delete(members, "iss") }},
		{name: "no jti", change: func(members map[string]any) { delete(members, "jti") }},
		{name: "a jti that is no id", change: func(members map[string]any) { members["jti"] = "grant" }},
		{name: "no sub", change: func(members map[string]any) { delete(members, "sub") }},
		{name: "no network_id", change: func(members map[string]any) { delete(members, "network_id") }},
		{name: "no endpoint_network_id", change: func(members map[string]any) { delete(members, "endpoint_network_id") }},
		{name: "a null jti", change: func(members map[string]any) { members["jti"] = nil }},
		{name: "a zero client", change: func(members map[string]any) { members["ur_client_id"] = Id{}.String() }},
		{name: "no host", change: func(members map[string]any) { delete(members, "host") }},
		{name: "an uppercase host", change: func(members map[string]any) { members["host"] = "Blog.a1b2c3d4e5.root.example" }},
		{name: "a host with a final dot", change: func(members map[string]any) { members["host"] = "blog.a1b2c3d4e5.root.example." }},
		{name: "a one-label host", change: func(members map[string]any) { members["host"] = "localhost" }},
		{name: "a long host", change: func(members map[string]any) { members["host"] = strings.Repeat("a.", 127) + "example" }},
		{name: "port 0", change: func(members map[string]any) { members["port"] = 0 }},
		{name: "port 65536", change: func(members map[string]any) { members["port"] = 65536 }},
		{name: "a port as text", change: func(members map[string]any) { members["port"] = "443" }},
		{name: "a /24", change: func(members map[string]any) { members["prefix"] = "192.0.2.0/24" }},
		{name: "a /48", change: func(members map[string]any) { members["prefix"] = "2001:db8:1::/48" }},
		{name: "a /128", change: func(members map[string]any) { members["prefix"] = "2001:db8:1:2::1/128" }},
		{name: "a /64 with host bits", change: func(members map[string]any) { members["prefix"] = "2001:db8:1:2::1/64" }},
		{name: "a v4-mapped prefix", change: func(members map[string]any) { members["prefix"] = "::ffff:192.0.2.10/128" }},
		{name: "a bare address", change: func(members map[string]any) { members["prefix"] = "192.0.2.10" }},
		{name: "visitor_pays off", change: func(members map[string]any) { members["visitor_pays"] = "off" }},
		{name: "no visitor_pays", change: func(members map[string]any) { delete(members, "visitor_pays") }},
		{name: "no iat", change: func(members map[string]any) { delete(members, "iat") }},
		{name: "an exp before its iat", change: func(members map[string]any) { members["exp"] = now.Add(-time.Second).Unix() }},
		{name: "an exp at its iat", change: func(members map[string]any) { members["exp"] = now.Unix() }},
		{name: "a life past 30 days", change: func(members map[string]any) { members["exp"] = now.Add(30*24*time.Hour + time.Second).Unix() }},
		{name: "a fractional exp", change: func(members map[string]any) { members["exp"] = float64(now.Add(time.Hour).Unix()) + 0.5 }},
	}
	for _, c := range cases {
		members := testChargeGrantClaimsMap(t, claims)
		c.change(members)
		payload, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		grant := signer.signRaw(t, signer.header(), payload)
		if verified, err := ParseTlsChargeGrant(grant, signer.keys, nil); verified != nil || !errors.Is(err, ErrTlsChargeGrantRefused) {
			t.Errorf("%s: answered %v, %v", c.name, verified, err)
		}
	}
	// the minting side refuses the same claims before it signs
	bad := testChargeGrantClaims(now)
	bad.Prefix = "192.0.2.0/24"
	if _, err := SignTlsChargeGrant(bad, signer.kid, signer.privateKey, nil); !errors.Is(err, ErrTlsChargeGrantRefused) {
		t.Fatalf("api would mint a /24: %v", err)
	}
	if _, err := SignTlsChargeGrant(claims, "chg-other", signer.privateKey, nil); !errors.Is(err, ErrTlsChargeGrantRefused) {
		t.Fatalf("api would sign under a kid that is not its key's: %v", err)
	}
}

// A grant is live from iat, less the skew, until exp, and not at exp: no slack past the visitor's consent.
func TestTlsChargeGrantChecksItsTime(t *testing.T) {
	signer := newTestChargeGrantSigner(t)
	now := testChargeGrantNow()
	claims := testChargeGrantClaims(now)
	grant := signer.sign(t, claims)
	settings := DefaultTlsChargeGrantSettings()
	cases := []struct {
		at   time.Time
		live bool
	}{
		{at: now, live: true},
		{at: now.Add(-settings.IssuedAtSkew), live: true},
		{at: now.Add(-settings.IssuedAtSkew - time.Second), live: false},
		{at: claims.ExpireTime().Add(-time.Second), live: true},
		{at: claims.ExpireTime(), live: false},
		{at: claims.ExpireTime().Add(time.Hour), live: false},
	}
	for _, c := range cases {
		verified, err := VerifyTlsChargeGrant(grant, signer.keys, c.at, nil)
		if c.live != (err == nil) || (!c.live && (verified != nil || !errors.Is(err, ErrTlsChargeGrantExpired))) {
			t.Errorf("at %v: answered %v, %v", c.at, verified, err)
		}
	}
	// the parse alone reads no clock
	parsed, err := ParseTlsChargeGrant(grant, signer.keys, nil)
	if err != nil || !errors.Is(parsed.CheckTime(claims.ExpireTime(), nil), ErrTlsChargeGrantExpired) {
		t.Fatalf("the parse answered %v, %v", parsed, err)
	}
}

// The document warpctl writes for the chg- set, {issuer, keys}, parses to a set that verifies the set's grants.
func TestTlsChargeGrantKeysReadTheIssuersDocument(t *testing.T) {
	first := newTestChargeGrantSigner(t)
	second := newTestChargeGrantSigner(t)
	jwk := func(signer *testChargeGrantSigner) map[string]string {
		publicKey := &signer.privateKey.PublicKey
		pad := func(i *big.Int) string {
			b := make([]byte, 32)
			i.FillBytes(b)
			return base64.RawURLEncoding.EncodeToString(b)
		}
		return map[string]string{"kty": "EC", "crv": "P-256", "kid": signer.kid, "alg": "ES256", "use": "sig", "x": pad(publicKey.X), "y": pad(publicKey.Y)}
	}
	document, err := json.MarshalIndent(map[string]any{"issuer": testChargeGrantIssuer, "keys": []any{jwk(first), jwk(second)}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseTlsChargeGrantKeys(document)
	if err != nil {
		t.Fatal(err)
	}
	if keys.Issuer() != testChargeGrantIssuer || keys.KeyCount() != 2 {
		t.Fatalf("the set holds %d keys of %q", keys.KeyCount(), keys.Issuer())
	}
	now := testChargeGrantNow()
	for _, signer := range []*testChargeGrantSigner{first, second} {
		if _, err := VerifyTlsChargeGrant(signer.sign(t, testChargeGrantClaims(now)), keys, now, nil); err != nil {
			t.Errorf("a grant under one of the set's keys: %v", err)
		}
	}

	// every key the set must not hold refuses the whole document
	refused := []struct {
		name     string
		document map[string]any
	}{
		{name: "no issuer", document: map[string]any{"keys": []any{jwk(first)}}},
		{name: "an issuer with a final slash", document: map[string]any{"issuer": testChargeGrantIssuer + "/", "keys": []any{jwk(first)}}},
		{name: "no key", document: map[string]any{"issuer": testChargeGrantIssuer, "keys": []any{}}},
	}
	mutated := func(name string, change func(key map[string]string)) {
		key := jwk(first)
		change(key)
		refused = append(refused, struct {
			name     string
			document map[string]any
		}{name: name, document: map[string]any{"issuer": testChargeGrantIssuer, "keys": []any{key, jwk(second)}}})
	}
	mutated("an svc- kid", func(key map[string]string) { key["kid"] = "svc-" + strings.TrimPrefix(key["kid"], "chg-") })
	mutated("a kid that is another key's", func(key map[string]string) { key["kid"] = second.kid })
	mutated("an RS256 key", func(key map[string]string) { key["alg"] = "RS256" })
	mutated("no alg", func(key map[string]string) { delete(key, "alg") })
	mutated("an encryption key", func(key map[string]string) { key["use"] = "enc" })
	mutated("a P-384 curve", func(key map[string]string) { key["crv"] = "P-384" })
	mutated("an OKP key", func(key map[string]string) { key["kty"] = "OKP" })
	mutated("a point off the curve", func(key map[string]string) {
		y, _ := base64.RawURLEncoding.DecodeString(key["y"])
		y[31] ^= 0x01
		key["y"] = base64.RawURLEncoding.EncodeToString(y)
	})
	mutated("a short coordinate", func(key map[string]string) { key["x"] = key["x"][:40] })
	for _, c := range refused {
		document, err := json.Marshal(c.document)
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := ParseTlsChargeGrantKeys(document); keys != nil || !errors.Is(err, ErrTlsChargeGrantKeysRefused) {
			t.Errorf("%s: answered %v, %v", c.name, keys, err)
		}
	}
	duplicate, _ := json.Marshal(map[string]any{"issuer": testChargeGrantIssuer, "keys": []any{jwk(first), jwk(first)}})
	if keys, err := ParseTlsChargeGrantKeys(duplicate); keys != nil || !errors.Is(err, ErrTlsChargeGrantKeysRefused) {
		t.Errorf("a kid twice: answered %v, %v", keys, err)
	}
	if keys, err := ParseTlsChargeGrantKeys([]byte("not json")); keys != nil || !errors.Is(err, ErrTlsChargeGrantKeysRefused) {
		t.Errorf("a document that is not one: answered %v, %v", keys, err)
	}
}

// A chg- kid is the key's RFC 7638 thumbprint, computed here from the key's coordinates as big integers, apart from
// the encoder's own path.
func TestTlsChargeGrantKidIsTheKeysThumbprint(t *testing.T) {
	for range 8 {
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pad := func(i *big.Int) string {
			b := make([]byte, 32)
			i.FillBytes(b)
			return base64.RawURLEncoding.EncodeToString(b)
		}
		canonical := `{"crv":"P-256","kty":"EC","x":"` + pad(privateKey.X) + `","y":"` + pad(privateKey.Y) + `"}`
		digest := sha256.Sum256([]byte(canonical))
		kid, err := TlsChargeGrantKid(&privateKey.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if kid != "chg-"+base64.RawURLEncoding.EncodeToString(digest[:]) {
			t.Fatalf("the kid %s is not the thumbprint", kid)
		}
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TlsChargeGrantKid(&other.PublicKey); !errors.Is(err, ErrTlsChargeGrantKeysRefused) {
		t.Fatalf("a P-384 key got a kid: %v", err)
	}
}

// The prefix holds a visitor of its own family alone: the /32's one address, or any address of the /64.
func TestTlsChargeGrantPrefixHoldsItsVisitorsAlone(t *testing.T) {
	cases := []struct {
		prefix  string
		visitor string
		inside  bool
	}{
		{prefix: "192.0.2.10/32", visitor: "192.0.2.10", inside: true},
		{prefix: "192.0.2.10/32", visitor: "::ffff:192.0.2.10", inside: true},
		{prefix: "192.0.2.10/32", visitor: "192.0.2.11", inside: false},
		{prefix: "192.0.2.10/32", visitor: "198.51.100.10", inside: false},
		{prefix: "192.0.2.10/32", visitor: "2001:db8:1:2::10", inside: false},
		{prefix: "2001:db8:1:2::/64", visitor: "2001:db8:1:2::10", inside: true},
		{prefix: "2001:db8:1:2::/64", visitor: "2001:db8:1:2:ffff:ffff:ffff:ffff", inside: true},
		{prefix: "2001:db8:1:2::/64", visitor: "2001:db8:1:2::10%eth0", inside: true},
		{prefix: "2001:db8:1:2::/64", visitor: "2001:db8:1:3::10", inside: false},
		{prefix: "2001:db8:1:2::/64", visitor: "192.0.2.10", inside: false},
		{prefix: "::/64", visitor: "::ffff:192.0.2.10", inside: false},
		// prefixes of any other form hold no one
		{prefix: "192.0.2.0/24", visitor: "192.0.2.10", inside: false},
		{prefix: "2001:db8:1::/48", visitor: "2001:db8:1:2::10", inside: false},
		{prefix: "2001:db8:1:2::10/128", visitor: "2001:db8:1:2::10", inside: false},
		{prefix: "2001:db8:1:2::10/64", visitor: "2001:db8:1:2::10", inside: false},
		{prefix: "::ffff:192.0.2.10/128", visitor: "192.0.2.10", inside: false},
		{prefix: "192.0.2.10", visitor: "192.0.2.10", inside: false},
		{prefix: "", visitor: "192.0.2.10", inside: false},
	}
	for _, c := range cases {
		visitor := netip.MustParseAddr(c.visitor)
		if inside := TlsChargeGrantPrefixContains(c.prefix, visitor); inside != c.inside {
			t.Errorf("%s holds %s: %v", c.prefix, c.visitor, inside)
		}
	}
	if TlsChargeGrantPrefixContains("192.0.2.10/32", netip.Addr{}) {
		t.Error("a prefix holds the invalid address")
	}
}

// What api writes at consent: the visitor's /32 or /64, host bits clear, which the prefix check then holds.
func TestTlsChargeGrantPrefixOfAVisitor(t *testing.T) {
	cases := []struct {
		visitor string
		prefix  string
	}{
		{visitor: "192.0.2.10", prefix: "192.0.2.10/32"},
		{visitor: "::ffff:192.0.2.10", prefix: "192.0.2.10/32"},
		{visitor: "2001:db8:1:2:3:4:5:6", prefix: "2001:db8:1:2::/64"},
		{visitor: "2001:db8:1:2::6%eth0", prefix: "2001:db8:1:2::/64"},
	}
	for _, c := range cases {
		visitor := netip.MustParseAddr(c.visitor)
		prefix, ok := TlsChargeGrantPrefix(visitor)
		if !ok || prefix != c.prefix || !TlsChargeGrantPrefixContains(prefix, visitor) {
			t.Errorf("%s: %q, %v", c.visitor, prefix, ok)
		}
	}
	if prefix, ok := TlsChargeGrantPrefix(netip.Addr{}); ok {
		t.Errorf("the invalid address has the prefix %q", prefix)
	}
}

// {tcr_<grant_id>} round-trips, the watched pattern matches it as Redis's glob would, and no other key parses.
func TestTlsChargeRevokedKeyRoundTrips(t *testing.T) {
	grantId := NewId()
	key := TlsChargeRevokedKey(grantId)
	if key != "{tcr_"+grantId.String()+"}" {
		t.Fatalf("the mark's key is %s", key)
	}
	if parsed, ok := ParseTlsChargeRevokedKey(key); !ok || parsed != grantId {
		t.Fatalf("the key parsed to %v, %v", parsed, ok)
	}
	if matched, err := path.Match(TlsChargeRevokedKeyPattern, key); err != nil || !matched {
		t.Fatalf("the pattern does not match the key: %v", err)
	}
	if matched, _ := path.Match(TlsChargeRevokedKeyPattern, TlsKillTriggerKey(grantId)); matched {
		t.Fatal("the pattern matches a kill's trigger")
	}
	for _, other := range []string{
		TlsKillTriggerKey(grantId),
		TlsKillKey(grantId),
		"{tcr_" + grantId.String() + "}n",
		"{tcr_" + strings.ReplaceAll(grantId.String(), "-", "") + "}",
		"{tcr_" + strings.ToUpper(grantId.String()) + "}",
		"{tcr_grant}",
		"tcr_" + grantId.String(),
	} {
		if parsed, ok := ParseTlsChargeRevokedKey(other); ok {
			t.Errorf("%s parsed to %v", other, parsed)
		}
	}
}
