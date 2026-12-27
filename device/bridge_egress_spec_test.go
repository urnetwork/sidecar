// §17.9's egress spec on an app device (BRIDGE-M8-02; D-BRIDGE-13, §18.17, owner decision 197): with
// BridgeSettings.EgressSpecOff a destination no entry holds takes today's route under exits and under none alike, no
// link to an exit is built and the status reads auto, while entries route as ever; the same rules with the spec on send
// it to the exit and reject it under none, so the switch is what moves an app's default route; and LinkCountMax 0, the
// iOS tunnel's, builds no link at all and answers each link entry and each exit with a reject.

package device_test

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The route fixture with an egress spec in mode, under exits the exit at fixture client 8.
func egressSpecTestFixture(mode bridge.BridgeEgressMode) *sidecartest.BridgeRulesFixture {
	fixture := routeTestFixture()
	fixture.Egress = &sidecartest.BridgeRulesFixtureEgress{Mode: mode}
	if mode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
		fixture.Egress.Exits = []sidecartest.BridgeRulesFixtureLink{{Target: 8, Route: 2}}
	}
	return fixture
}

// With the spec off, the default route is today's under exits and under none, nothing builds to the exit, the status
// reads auto, and an entry still takes its link.
func TestEgressSpecOffKeepsTodaysRoute(t *testing.T) {
	for _, mode := range []bridge.BridgeEgressMode{bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE} {
		test := newRouteTest(t, egressSpecTestFixture(mode), func(settings *device.BridgeSettings) {
			settings.EgressSpecOff = true
		})
		if client := test.bridge.Route(routeTestUdp(routeTestSource, "203.0.113.9", 443)); client != nil {
			t.Errorf("%v off: a public destination routed to %T, want today's route", mode, client)
		}
		if status := test.bridge.Status(); status.EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO {
			t.Errorf("%v off: the status reads %v", mode, status.EgressMode)
		}
		if link := test.awaitLink(routeTestUdp(routeTestSource, "100.80.1.4", 9)); link.Target != sidecartest.BridgeFixtureClientId(4) {
			t.Errorf("%v off: the entry rode %v", mode, link.Target)
		}
		if count := test.host.BuildCount(sidecartest.BridgeFixtureClientId(8)); count != 0 {
			t.Errorf("%v off: %d links built to the exit", mode, count)
		}
	}
}

// With the spec on, the same rules send a destination no entry holds to the exit under exits, and only there, and
// reject it under none, so nothing reaches today's route.
func TestEgressSpecOnSendsOnlyToAnExitOrNowhere(t *testing.T) {
	exits := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), nil)
	exit := exits.awaitLink(routeTestUdp(routeTestSource, "203.0.113.9", 443))
	if exit.Target != sidecartest.BridgeFixtureClientId(8) {
		t.Fatalf("exited over %v", exit.Target)
	}
	for _, destination := range []string{"198.51.100.7", "203.0.113.77"} {
		if client := exits.bridge.Route(routeTestUdp(routeTestSource, destination, 443)); client != exit {
			t.Errorf("under exits %s routed to %T, want the exit", destination, client)
		}
	}
	none := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE), nil)
	for _, destination := range []string{"203.0.113.9", "198.51.100.7"} {
		if _, ok := none.bridge.Route(routeTestUdp(routeTestSource, destination, 443)).(*device.BridgeRejectClient); !ok {
			t.Errorf("under none %s was not rejected", destination)
		}
	}
	if builds := none.host.Builds(); len(builds) != 0 {
		t.Errorf("under none %d links were built", len(builds))
	}
}

// LinkCountMax 0, the iOS tunnel's until §22.9 measures a link (owner decision 100): no link is ever built, and a link
// entry and the exits each answer with a reject, never today's route.
func TestLinkCountMaxZeroBuildsNothingAndRejects(t *testing.T) {
	test := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), func(settings *device.BridgeSettings) {
		settings.LinkCountMax = 0
	})
	for _, destination := range []string{"100.80.1.4", "100.80.1.5", "192.0.2.9", "203.0.113.9"} {
		for range 3 {
			if _, ok := test.bridge.Route(routeTestUdp(routeTestSource, destination, 9)).(*device.BridgeRejectClient); !ok {
				t.Errorf("%s was not rejected", destination)
			}
		}
	}
	if builds := test.host.Builds(); len(builds) != 0 {
		t.Errorf("%d links were built", len(builds))
	}
}

// TestMeasuredEnclaveBridgeKeepsDefaultEgressNone holds the opted-in bridge across rule publication.
func TestMeasuredEnclaveBridgeKeepsDefaultEgressNone(t *testing.T) {
	fixture := egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS)
	fixture.Egress.RequireDefaultEgress = true
	measured := newRouteTest(t, fixture, func(settings *device.BridgeSettings) {
		settings.EnclaveEgressNone = true
	})
	check := func() {
		t.Helper()
		status := measured.bridge.Status()
		if status.EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE ||
			status.EgressExitCount != 0 || status.DefaultEgressRequired {
			t.Fatalf("the enclave took the config's default exit: %+v", status)
		}
		if _, ok := measured.bridge.Route(routeTestUdp(routeTestSource, "203.0.113.9", 443)).(*device.BridgeRejectClient); !ok {
			t.Fatal("the enclave's public packet was not rejected")
		}
	}
	check()
	measured.bridge.CheckClock()
	check()
	if link := measured.awaitLink(routeTestUdp(routeTestSource, "100.80.1.4", 9)); link.Target != sidecartest.BridgeFixtureClientId(4) {
		t.Fatalf("the overlay route reached %v", link.Target)
	}

	ordinary := newRouteTest(t, fixture, nil)
	if status := ordinary.bridge.Status(); !status.DefaultEgressRequired || status.EgressExitCount != 1 {
		t.Fatalf("ordinary default egress changed: %+v", status)
	}
}

// A measured enclave's bridge takes the mode its daemon puts in force only where the state in force names the same one,
// and any other closes it again at once.
func TestMeasuredEnclaveBridgeTakesItsDaemonsMode(t *testing.T) {
	packet := routeTestUdp(routeTestSource, "203.0.113.9", 443)
	for name, test := range map[string]struct {
		stated, set, want bridge.BridgeEgressMode
	}{
		"the state's exits": {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS},
		"no exits stated":   {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE},
		"auto":              {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO},
		"auto over exits":   {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE},
		"auto over none":    {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE},
		"none":              {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE},
		"an unknown mode":   {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode(99), bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE},
	} {
		t.Run(name, func(t *testing.T) {
			measured := newRouteTest(t, egressSpecTestFixture(test.stated), func(settings *device.BridgeSettings) {
				settings.EnclaveEgressNone = true
			})
			closed := func() {
				t.Helper()
				if _, ok := measured.bridge.Route(packet).(*device.BridgeRejectClient); !ok || measured.bridge.Status().EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE {
					t.Fatalf("it isn't closed: %+v", measured.bridge.Status())
				}
			}
			closed()
			if !measured.bridge.SetEnclaveEgress(test.set) {
				t.Fatal("a measured enclave's bridge refused its daemon's word")
			}
			if mode := measured.bridge.Status().EgressMode; mode != test.want {
				t.Fatalf("%v is in force, want %v", mode, test.want)
			}
			switch test.want {
			case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
				if link := measured.awaitLink(packet); link.Target != sidecartest.BridgeFixtureClientId(8) {
					t.Fatalf("it left over %v", link.Target)
				}
			case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
				if client := measured.bridge.Route(packet); client != nil {
					t.Fatalf("it went to %T, want the device's own route", client)
				}
			default:
				closed()
			}
			if !measured.bridge.SetEnclaveEgress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE) {
				t.Fatal("a measured enclave's bridge refused to close")
			}
			closed()
		})
	}
	ordinary := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE), nil)
	if ordinary.bridge.SetEnclaveEgress(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO) ||
		ordinary.bridge.Status().EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE {
		t.Fatalf("an ordinary bridge took a mode: %+v", ordinary.bridge.Status())
	}
}

// The daemon's own fetches have the exits that its agents have (EnclaveExitLinks), and only while exits is in force.
func TestMeasuredEnclaveBridgeFetchesByItsEgress(t *testing.T) {
	measured := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), func(settings *device.BridgeSettings) {
		settings.EnclaveEgressNone = true
	})
	for _, step := range []struct {
		mode  bridge.BridgeEgressMode
		count int
	}{
		{bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, 0}, {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, 1},
		{bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, 0}, {bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, 1},
		{bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, 0},
	} {
		if !measured.bridge.SetEnclaveEgress(step.mode) {
			t.Fatal("a measured enclave's bridge refused its daemon's word")
		}
		if links := measured.bridge.EnclaveExitLinks(); len(links) != step.count {
			t.Errorf("under %s its fetches have %d exits, want %d", step.mode, len(links), step.count)
		}
	}
	ordinary := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), nil)
	if links := append(ordinary.bridge.EnclaveExitLinks(), ordinary.bridge.ComputeExitLinks("tag:elsewhere")...); len(links) != 0 {
		t.Errorf("an ordinary bridge answers its default egress for a selector: %v", links)
	}
}

// §11.8 on the enclave's own bridge: its default egress opens only by its daemon, at the mode the rules in force carry
// and no other, closes at once when a state moves the rules to another mode, and closes again on the daemon's word.
// An ordinary bridge takes no such word.
func TestMeasuredEnclaveBridgeOpensOnlyTheRulesOwnMode(t *testing.T) {
	const auto, exits, none = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS,
		bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	public := routeTestUdp(routeTestSource, "203.0.113.9", 443)
	measuredTest := func(fixture *sidecartest.BridgeRulesFixture) *routeTest {
		return newRouteTest(t, fixture, func(settings *device.BridgeSettings) {
			settings.EnclaveEgressNone = true
		})
	}
	open := func(test *routeTest, mode bridge.BridgeEgressMode) {
		t.Helper()
		if !test.bridge.SetEnclaveEgress(mode) {
			t.Fatal("a measured enclave's bridge refused its daemon's word")
		}
	}
	checkClosed := func(test *routeTest, when string) {
		t.Helper()
		if status := test.bridge.Status(); status.EgressMode != none || status.EgressExitCount != 0 {
			t.Fatalf("%s the status reads %+v", when, status)
		}
		if client, ok := test.bridge.Route(public).(*device.BridgeRejectClient); !ok {
			t.Fatalf("%s a public packet took %T", when, client)
		}
	}

	// a config that names no egress is auto, every subject's default: today's route, the tun's own destination
	quiet := measuredTest(routeTestFixture())
	checkClosed(quiet, "at the start")
	open(quiet, exits)
	checkClosed(quiet, "opened for exits under auto rules")
	open(quiet, none)
	checkClosed(quiet, "opened for none")
	open(quiet, auto)
	if status := quiet.bridge.Status(); status.EgressMode != auto {
		t.Fatalf("opened for auto the status reads %v", status.EgressMode)
	}
	if client := quiet.bridge.Route(public); client != nil {
		t.Fatalf("opened for auto a public packet took %T, want the tun's destination", client)
	}

	// the config moves to exits: the auto gate closes with the state that says so, before the daemon has read it
	moved := proto.CloneOf(quiet.bridge.Decision().BridgeState)
	moved.Rules = egressSpecTestFixture(exits).Bytes()
	if err := quiet.bridge.SetState(moved, nil); err != nil {
		t.Fatal(err)
	}
	checkClosed(quiet, "after the rules moved to exits")
	open(quiet, exits)
	if link := quiet.awaitLink(public); link.Target != sidecartest.BridgeFixtureClientId(8) {
		t.Fatalf("opened for exits a public packet reached %v", link.Target)
	}
	links := quiet.bridge.EnclaveExitLinks()
	if len(links) != 1 {
		t.Fatalf("opened for exits its fetches have %d exits", len(links))
	}
	if target, ok := device.BridgeComputeExitTarget(links[0]); !ok || target.ClientId != sidecartest.BridgeFixtureClientId(8) {
		t.Fatalf("opened for exits its fetches leave by %+v", target)
	}
	open(quiet, none)
	checkClosed(quiet, "after the daemon closed it")
	if links := quiet.bridge.EnclaveExitLinks(); len(links) != 0 {
		t.Fatalf("closed, its fetches have %d exits", len(links))
	}

	ordinary := newRouteTest(t, egressSpecTestFixture(none), nil)
	if ordinary.bridge.SetEnclaveEgress(auto) {
		t.Fatal("an ordinary device's bridge took an enclave daemon's word")
	}
	checkClosed(ordinary, "on an ordinary device under none")
	if links := newRouteTest(t, egressSpecTestFixture(exits), nil).bridge.EnclaveExitLinks(); len(links) != 0 {
		t.Fatalf("an ordinary device's bridge gave an enclave's fetches %d exits", len(links))
	}
}

// No mode takes an enclave's packet to what is no internet: not auto's public exit, which would report the person for it, and
// not an exit's own local network. An ordinary bridge leaves that to its exit, as before.
func TestMeasuredEnclaveBridgeNeverSendsInside(t *testing.T) {
	inside := [][]byte{
		routeTestIpv6Udp("fd00::2", "fe80::1", 53), routeTestIpv6Udp("fd00::2", "fd12::1", 53),
		routeTestIpv6Udp("fd00::2", "64:ff9b::a9fe:a9fe", 80), routeTestIpv6Udp("fd00::2", "::ffff:169.254.169.254", 80),
	}
	for _, address := range []string{
		"169.254.169.254", "168.63.129.16", "10.9.8.7", "172.16.0.1", "192.168.1.1", "100.100.100.200", "127.0.0.1", "198.18.0.1", "192.0.0.192",
		"224.0.0.251", "255.255.255.255", "0.0.0.0",
	} {
		inside = append(inside, routeTestUdp(routeTestSource, address, 80))
	}
	inside = append(inside, inside[0][:8])
	for _, mode := range []bridge.BridgeEgressMode{bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS} {
		measured := newRouteTest(t, egressSpecTestFixture(mode), func(settings *device.BridgeSettings) {
			settings.EnclaveEgressNone = true
		})
		if !measured.bridge.SetEnclaveEgress(mode) {
			t.Fatalf("%s was not taken", mode)
		}
		for i, packet := range inside {
			if _, ok := measured.bridge.Route(packet).(*device.BridgeRejectClient); !ok {
				t.Errorf("under %s packet %d was not rejected", mode, i)
			}
		}
		if mode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO {
			if client := measured.bridge.Route(routeTestIpv6Udp("fd00::2", "2001:db8::1", 443)); client != nil {
				t.Errorf("a public address went to %T", client)
			}
		}
		if link := measured.awaitLink(routeTestUdp(routeTestSource, "100.80.1.4", 9)); link.Target != sidecartest.BridgeFixtureClientId(4) {
			t.Errorf("under %s the network's own device reached %v", mode, link.Target)
		}
	}
	ordinary := newRouteTest(t, egressSpecTestFixture(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), nil)
	if client := ordinary.bridge.Route(routeTestUdp(routeTestSource, "192.168.1.1", 80)); client != nil {
		t.Errorf("an ordinary device's packet went to %T", client)
	}
}
