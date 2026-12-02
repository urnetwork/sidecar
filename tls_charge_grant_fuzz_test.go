//go:build !ios_extension && !js

// FuzzTlsChargeGrant (§22.6's parser rule for what tlsedge decodes from a peer): a TlsChargeBind's grant is the
// front's to choose, so the grant parser takes any bytes without a panic, refuses what it refuses with
// ErrTlsChargeGrantRefused and no claims, and passes nothing whose form the format refuses. The prefix check beside it
// takes any prefix text and any address the same way, and holds no visitor of another family. go's fuzz corpus
// reader needs a file system, which the js legs have none of, so this file is off them.

package sidecar

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A fixed P-256 key, so a seed signed in one run verifies in the next and the corpus keeps meaning something: a
// deterministic key belongs only in a test, as this one is (connect/CODESTYLE.md's randomness rule).
func testChargeGrantFuzzSigner(t testing.TB) *testChargeGrantSigner {
	t.Helper()
	scalar := make([]byte, 32)
	for index := range scalar {
		scalar[index] = byte(index + 1)
	}
	privateKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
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

func FuzzTlsChargeGrant(f *testing.F) {
	signer := testChargeGrantFuzzSigner(f)
	now := testChargeGrantNow()
	valid := signer.sign(f, testChargeGrantClaims(now))
	parts := strings.Split(valid, ".")
	required := testChargeGrantClaims(now)
	required.VisitorPays = TlsChargeVisitorPaysRequired
	required.ClientId = nil
	required.Prefix = "2001:db8:1:2::/64"
	for _, seed := range []struct {
		grant   string
		prefix  string
		address []byte
	}{
		{grant: valid, prefix: "192.0.2.10/32", address: netip.MustParseAddr("192.0.2.10").AsSlice()},
		{grant: signer.sign(f, required), prefix: "2001:db8:1:2::/64", address: netip.MustParseAddr("2001:db8:1:2::10").AsSlice()},
		{grant: parts[0] + "." + parts[1] + ".", prefix: "2001:db8:1:2::10/64", address: nil},
		{grant: parts[0] + "..", prefix: "::ffff:192.0.2.10/128", address: netip.MustParseAddr("::ffff:192.0.2.10").AsSlice()},
		{grant: "..", prefix: "192.0.2.0/24", address: []byte{192, 0, 2}},
		{grant: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", prefix: "", address: []byte{}},
		{grant: strings.Repeat("A", 2049), prefix: "/", address: make([]byte, 16)},
	} {
		f.Add(seed.grant, seed.prefix, seed.address)
	}
	settings := DefaultTlsChargeGrantSettings()
	f.Fuzz(func(t *testing.T, grant string, prefix string, address []byte) {
		claims, err := ParseTlsChargeGrant(grant, signer.keys, nil)
		if err != nil {
			if claims != nil || !errors.Is(err, ErrTlsChargeGrantRefused) {
				t.Fatalf("a refusal answered claims or another error: %v", err)
			}
		} else {
			if claims.validate(settings) != nil || claims.Issuer != signer.keys.Issuer() {
				t.Fatal("a grant passed whose claims the format refuses")
			}
			// its time reads without a panic either way
			claims.CheckTime(now, settings)
			claims.CheckTime(time.Unix(claims.ExpireAt, 0), settings)
		}
		visitor, ok := netip.AddrFromSlice(address)
		if !ok {
			visitor = netip.Addr{}
		}
		if TlsChargeGrantPrefixContains(prefix, visitor) {
			parsed, ok := tlsChargeGrantParsePrefix(prefix)
			if !ok || parsed.Addr().Is4() != visitor.Unmap().Is4() || !parsed.Contains(visitor.Unmap().WithZone("")) {
				t.Fatal("a prefix held a visitor outside it or of another family")
			}
		}
		if visitor.IsValid() {
			own, ok := TlsChargeGrantPrefix(visitor)
			if !ok || !TlsChargeGrantPrefixContains(own, visitor) {
				t.Fatal("a visitor's own prefix does not hold it")
			}
		}
	})
}
