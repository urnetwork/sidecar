//go:build darwin

package main

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
)

// The primary service's default route is the unscoped one, and the scoped ones of the others come after it.
func TestNetworkChangeDarwinDefaultRoutes(t *testing.T) {
	world := newTestDarwinWorld(t)
	first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.1")
	all := netip.MustParsePrefix("0.0.0.0/0")
	world.kernel.table = []urTunDarwinRoute{
		{dst: all, index: 4, gateway: first, flags: unix.RTF_UP | unix.RTF_GATEWAY},
		{dst: all, index: 5, gateway: second, flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_IFSCOPE},
		{dst: all, index: 6, gateway: second, flags: unix.RTF_GATEWAY},
		{dst: netip.MustParsePrefix("192.0.2.0/24"), index: 4, flags: unix.RTF_UP},
	}
	routes, err := world.system.DefaultRoutes()
	if err != nil {
		t.Fatal(err)
	}
	want := []urDefaultRoute{{ipv4: true, index: 4, gateway: first}, {ipv4: true, index: 5, gateway: second, rank: 1}}
	if !slices.Equal(routes, want) {
		t.Fatalf("%+v", routes)
	}
}

// This Mac's routing socket and table answer the daemon's watch without a right: it starts, reads the path and ends.
func TestNetworkChangeDarwinWatchesThisMac(t *testing.T) {
	system := urNetworkPlatform(sidecar.NewNoopLogger())
	log := &testNetworkLog{Logger: sidecar.NewNoopLogger()}
	reads := make(chan struct{}, 1024)
	watch := newUrNetworkWatch(&urNetworkWatchArgs{System: &testNetworkDarwinReads{urNetworkSystem: system, reads: reads}, Log: log, Changed: func() {}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch.run(ctx)
	}()
	select {
	case <-reads:
	case <-time.After(urTestTimeout):
		t.Error("the path was not read")
	}
	cancel()
	<-done
	if len(log.warnings) != 0 {
		t.Fatalf("%q", log.warnings)
	}
	if _, err := watch.read(urNetworkPath{}); err != nil {
		t.Fatal(err)
	}
}

// A platform's half, each reading of the routes told.
type testNetworkDarwinReads struct {
	urNetworkSystem
	reads chan struct{}
}

func (self *testNetworkDarwinReads) DefaultRoutes() ([]urDefaultRoute, error) {
	routes, err := self.urNetworkSystem.DefaultRoutes()
	select {
	case self.reads <- struct{}{}:
	default:
	}
	return routes, err
}
