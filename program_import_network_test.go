//go:build !ios_extension && !sidecar_http

// Import setup DNS results must respect newer policy checks and phase closure.

package sidecar

import (
	"context"
	"net/netip"
	"testing"
)

// Resolve a second answer before the first returns, without a timing dependency.
type importLookupFixture struct {
	during func()
	second bool
}

// Only the stale result contains the first address.
func (self *importLookupFixture) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if self.second {
		return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
	}
	self.second = true
	self.during()
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
}

// A newer refusal, a newer grant or a closed phase each invalidate the stale answer.
func TestProgramImportSetupResolverOrder(t *testing.T) {
	ctx := t.Context()
	const host = "registry.example"
	for _, change := range []string{"refused", "granted", "closed"} {
		resolver := &importLookupFixture{}
		check := &EgressAddressCheck{}
		if change == "refused" {
			check.NetworkPrefixes = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		}
		gate := &ProgramImportNetwork{resolver: resolver, check: check, allowed: []string{host}, lookups: map[string]*importLookup{}}
		resolver.during = func() {
			if change == "closed" {
				gate.close()
				return
			}
			answers, err := gate.Resolve(ctx, host)
			if (err == nil) != (change == "granted") {
				t.Fatal(change, err)
			}
			if len(answers) > 0 {
				answers[0] = netip.MustParseAddr("192.0.2.10")
			}
		}
		if _, err := gate.Resolve(ctx, host); err == nil || gate.Permit(host, "tcp", netip.MustParseAddrPort("192.0.2.10:443"), 0) {
			t.Fatal(change, "stale grant")
		}
		if gate.Permit(host, "tcp", netip.MustParseAddrPort("198.51.100.8:443"), 0) != (change == "granted") {
			t.Fatal(change, "new answer lost")
		}
	}
}

// A cancelled resolution must not issue a second lookup, and an earlier
// result cannot authorize a setup connection after the cancelled refresh.
func TestProgramImportCancelledLookup(t *testing.T) {
	const host = "registry.example"
	resolver := &importLookupFixture{during: func() {}}
	gate := &ProgramImportNetwork{resolver: resolver, check: &EgressAddressCheck{}, allowed: []string{host}, lookups: map[string]*importLookup{}}
	answers, err := gate.Resolve(t.Context(), host)
	if err != nil || len(answers) != 1 {
		t.Fatal("initial answer", err)
	}
	resolver.second = false
	resolver.during = func() { t.Fatal("cancelled lookup reached resolver") }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := gate.Resolve(ctx, host); err == nil || gate.Permit(host, "tcp", netip.AddrPortFrom(answers[0], 443), 0) {
		t.Fatal("cancelled lookup preserved a grant")
	}
}
