// Full traffic uses the tunnel resolver. The local exceptions are fixed,
// even when the network has a public route or advertises a resolver.

package main

import (
	"errors"
	"github.com/urnetwork/sidecar/tunhelper"
	"net/netip"
	"testing"
)

// Cover the host's own public ranges too and keep local addresses out.
func TestFullTunnelPublicAndLocalRoutes(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	defer link.close()
	want.TunnelDns = true
	k.held = append(k.held, testHeld("::/0", "fe80::1", 4, 0), testHeld("2001:db8:1::/48", "", 4, 0))
	if got := link.set(want); got.DefaultTraffic != tunhelper.DefaultOn || !got.Names {
		t.Fatalf("full tunnel: %+v", got)
	}
	for _, row := range []struct {
		address string
		index   int
	}{
		{address: "192.0.2.37", index: link.index},
		{address: "198.51.100.53", index: link.index},
		{address: "2001:db8:1::a", index: link.index},
		{address: "100.72.0.53", index: link.index},
		{address: "10.0.0.1", index: 4},
		{address: "172.16.1.5", index: 4},
		{address: "fd00::53", index: 4},
		{address: "192.168.1.1", index: 4},
	} {
		if way, err := k.way(netip.MustParseAddr(row.address), 0); err != nil || way != row.index {
			t.Errorf("to %s: %d %v, want %d", row.address, way, err, row.index)
		}
	}
}

// An older daemon can still connect devices but cannot promise this mode.
func TestFullTunnelNeedsDns(t *testing.T) {
	link, _, want := openReviewTunnel(t)
	defer link.close()
	want.TunnelDns = false
	if got := link.set(want); got.DefaultTraffic != tunhelper.DefaultRefused {
		t.Fatalf("without resolver support: %+v", got)
	}
}

// A store session lives until release or a simulated system restart.
type testDnsLease struct {
	address netip.Addr
	slot    int
	live    bool
}

// Reject a collision with another live session.
func (self *testKernel) defaultResolver(index, slot int, address netip.Addr) (dnsLease, error) {
	if self.dnsRefused || index != testTunnelIndex || self.defaultDns != nil && self.defaultDns.active() && slot == self.defaultDns.slot {
		return nil, errors.New("DNS service unavailable")
	}
	self.defaultDns = &testDnsLease{address: address, slot: slot, live: true}
	return self.defaultDns, nil
}

// Whether this value remains in the store.
func (self *testDnsLease) active() bool { return self.live }

// Release this value alone.
func (self *testDnsLease) close() { self.live = false }

// A failed swap preserves the previous session and cannot confirm the
// new state. A later request replaces it or restores a missing service.
func TestFullTunnelDnsFollowsChanges(t *testing.T) {
	link, k, want := openReviewTunnel(t)
	k.dnsRefused = true
	if d := link.set(want); d.DefaultTraffic != tunhelper.DefaultRefused || d.Names || k.has(parts4[0].String()) {
		t.Fatalf("failed start: %+v", d)
	}
	start := func() {
		t.Helper()
		k.dnsRefused = false
		if d := link.set(want); d.DefaultTraffic != tunhelper.DefaultOn || !d.Names || k.defaultDns.address != want.Resolver || !k.defaultDns.active() {
			t.Fatalf("start: %+v", d)
		}
	}
	start()
	first := k.defaultDns
	want.Resolver = netip.MustParseAddr("100.72.0.55")
	k.dnsRefused = true
	if d := link.set(want); d.DefaultTraffic != tunhelper.DefaultRefused || d.Names || !first.active() {
		t.Fatalf("failed change: %+v", d)
	}
	start()
	if first.active() {
		t.Fatal("old session remained")
	}
	k.defaultDns.close()
	start()
	link.close()
	if k.defaultDns.active() {
		t.Fatal("default DNS survived close")
	}
}
