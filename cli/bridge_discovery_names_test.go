// The advertising proxy's names beside this machine's own (Q-BRIDGE-11; §17.7.1): an instance that comes to this
// computer's links, or leaves them, has the proxy's registrations judged again as the gatherer reports it, and a report
// that moves no name does not.

package main

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A gatherer whose reports the test makes.
type testNamesGatherer struct {
	reports chan func(gathered []*sidecar.BridgeDiscoveryGathered)
}

func (self *testNamesGatherer) Gather(ctx context.Context, types []string, report func(gathered []*sidecar.BridgeDiscoveryGathered)) {
	select {
	case self.reports <- report:
	case <-ctx.Done():
	}
	<-ctx.Done()
}

// An advertising proxy that keeps each set it is handed.
type testNamesProxy struct {
	sets chan []*sidecar.BridgeDiscoveryRegistration
}

func (self *testNamesProxy) Set(registrations []*sidecar.BridgeDiscoveryRegistration, translated func(address netip.Addr) netip.Addr) {
	self.sets <- registrations
}

func (self *testNamesProxy) Status() urDiscoveryProxyStatus { return urDiscoveryProxyStatus{} }

func (self *testNamesProxy) Close() {}

// A link that carries the network, neither ur tun's nor the app's, so nothing else in the daemon takes it down.
type testNamesLink struct{ urAppDiscoveryLink }

func TestDaemonNamesRemoteDevicesByWhatTheLanHolds(t *testing.T) {
	gatherer := &testNamesGatherer{reports: make(chan func(gathered []*sidecar.BridgeDiscoveryGathered), 1)}
	proxy := &testNamesProxy{sets: make(chan []*sidecar.BridgeDiscoveryRegistration, 16)}
	gather, advertise := urDiscoveryGathererOf, urDiscoveryProxyOf
	urDiscoveryGathererOf = func(sidecar.Logger, *sidecar.BridgeDiscoverySettings) sidecar.BridgeDiscoveryGatherer {
		return gatherer
	}
	urDiscoveryProxyOf = func(context.Context, sidecar.Logger, urDiscoveryProxyLink) urDiscoveryProxy { return proxy }
	t.Cleanup(func() { urDiscoveryGathererOf, urDiscoveryProxyOf = gather, advertise })
	world := newTestUrFollowWorldFollowing(t, 1)
	network := world.networks[0]
	world.host(network, nil)
	world.saveBlock(network, 80)
	built := world.awaitFollowBuilt(network)
	world.awaitEnforcing(built)
	if built.discovery == nil {
		t.Fatal("no discovery beside the bridge")
	}
	built.discovery.setViewing(testNamesLink{})
	if len(proxy.sets) != 1 {
		t.Fatalf("%d sets as the network came to be carried", len(proxy.sets))
	}
	<-proxy.sets
	// the person's own view has the gatherer run
	built.discovery.component.Devices()
	var report func(gathered []*sidecar.BridgeDiscoveryGathered)
	select {
	case report = <-gatherer.reports:
	case <-time.After(urTestTimeout):
		t.Fatal("the gatherer did not start")
	}
	printer := func(expires time.Duration) *sidecar.BridgeDiscoveryGathered {
		return &sidecar.BridgeDiscoveryGathered{Name: "Synthetic Printer", Service: "_ipp._tcp", Port: 631, HostName: "printer.local.",
			Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.20")}, Expires: time.Now().Add(expires)}
	}
	for _, step := range []struct {
		what     string
		gathered []*sidecar.BridgeDiscoveryGathered
		setCount int
	}{
		{"a printer came to the LAN", []*sidecar.BridgeDiscoveryGathered{printer(time.Minute)}, 1},
		{"the printer said so again", []*sidecar.BridgeDiscoveryGathered{printer(2 * time.Minute)}, 0},
		{"the printer left", nil, 1},
	} {
		report(step.gathered)
		if setCount := len(proxy.sets); setCount != step.setCount {
			t.Errorf("%s: the proxy was handed %d sets, want %d", step.what, setCount, step.setCount)
		}
		for 0 < len(proxy.sets) {
			<-proxy.sets
		}
	}
}
