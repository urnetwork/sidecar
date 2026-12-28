// Private names (bridge_zone.go): a name of the table owned and answering its address whatever its case or trailing
// dot, under each zone, while the zone's apex, deeper names, other zones and published names pass; no zone before a
// state; a new state's names in force at once through the same LocalZone; and the names that wait for a state.

package device_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An IPv4 address as BridgeState.names holds one.
func zoneTestAddress(literal string) uint32 {
	octets := netip.MustParseAddr(literal).As4()
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
}

// The zone the tests answer from: two clients under the network's zone and an alias zone.
func zoneTestZone() *device.BridgeZone {
	return device.NewBridgeZone(
		map[string]uint32{"laptop": zoneTestAddress("100.80.1.4"), "Build-Box": zoneTestAddress("100.80.1.9")},
		[]string{"acme.ur.example", "Alias.Example."},
		nil,
	)
}

// A name of the table is owned and answers its address for every query type, whatever its case and a trailing dot,
// under each zone, with NameTtl's 60 s.
func TestBridgeZoneAnswersANameOfTheTable(t *testing.T) {
	zone := zoneTestZone()
	cases := []struct {
		host string
		want string
	}{
		{host: "laptop.acme.ur.example", want: "100.80.1.4"},
		{host: "LAPTOP.Acme.UR.example.", want: "100.80.1.4"},
		{host: "build-box.acme.ur.example", want: "100.80.1.9"},
		{host: "laptop.alias.example", want: "100.80.1.4"},
	}
	for _, c := range cases {
		for _, qtype := range []uint16{1, 28, 65, 15, 16} {
			addrs, ttl, owned := zone.Answer(c.host, qtype)
			if !owned || ttl != 60 || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr(c.want)}) {
				t.Fatalf("%s type %d: %v, ttl %d, owned %v", c.host, qtype, addrs, ttl, owned)
			}
		}
	}
	if zone.NameCount() != 2 {
		t.Fatalf("%d names", zone.NameCount())
	}
}

// Every other name passes: the zone's apex, another zone, a published name and the root. A name under a client's is
// §12.9.1's DNS-SD target form since owner decision 778, which the zone owns (bridge_discovery_test.go).
func TestBridgeZonePassesOtherNames(t *testing.T) {
	zone := zoneTestZone()
	for _, host := range []string{"acme.ur.example", "laptop.other.example", "app.acme.ur.example", "", "."} {
		if addrs, _, owned := zone.Answer(host, 1); owned || addrs != nil {
			t.Fatalf("%q was owned: %v", host, addrs)
		}
	}
}

// Before a state there is no zone; once a state names clients, its names answer, and the next state's answer through
// the same LocalZone at once.
func TestBridgeLocalZoneFollowsTheState(t *testing.T) {
	log := device.NewBridgeLogFixtureForTest(t)
	log.Base(true)
	log.Tick()
	bridgeBridge, err := device.NewBridge(context.Background(), log.EmptyStore(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bridgeBridge.Close)
	if bridgeBridge.LocalZone() != nil {
		t.Fatal("a zone before any posture")
	}
	if err := bridgeBridge.SetPending(log.Pending()); err != nil {
		t.Fatal(err)
	}
	if bridgeBridge.LocalZone() != nil {
		t.Fatal("a zone while pending")
	}
	rules := (&sidecartest.BridgeRulesFixture{Block: "100.80.0.0/16"}).Bytes()
	state, stateLog := log.State(rules, true)
	state.Names = map[string]uint32{"laptop": zoneTestAddress("100.80.1.4")}
	state.NameZones = []string{"acme.ur.example"}
	if err := bridgeBridge.SetState(state, stateLog); err != nil {
		t.Fatal(err)
	}
	zone := bridgeBridge.LocalZone()
	if zone == nil {
		t.Fatal("no zone with a state")
	}
	if addrs, _, owned := zone.Answer("laptop.acme.ur.example", 1); !owned || addrs[0] != netip.MustParseAddr("100.80.1.4") {
		t.Fatalf("the first state answered %v, %v", addrs, owned)
	}
	log.Tick()
	next, nextLog := log.State(rules, true)
	next.Names = map[string]uint32{"laptop": zoneTestAddress("100.80.2.4"), "desk": zoneTestAddress("100.80.2.5")}
	next.NameZones = []string{"acme.ur.example"}
	if err := bridgeBridge.SetState(next, nextLog); err != nil {
		t.Fatal(err)
	}
	if addrs, _, owned := zone.Answer("laptop.acme.ur.example", 1); !owned || addrs[0] != netip.MustParseAddr("100.80.2.4") {
		t.Fatalf("the next state's name answered %v, %v", addrs, owned)
	}
	if _, _, owned := zone.Answer("desk.acme.ur.example", 1); !owned {
		t.Fatal("the next state's new name did not answer")
	}
	if status := bridgeBridge.Status(); status.NameCount != 2 {
		t.Fatalf("status names %d", status.NameCount)
	}
}

// Where the device knows the zones before a state, each name below one waits from the pending posture on, never owned; the
// state's names then answer at once, one it doesn't name passes through again, a posture held pending has them wait
// again, and a signed-out one has nothing wait. Other names, and the zone's own, pass all along.
func TestBridgeLocalZoneWaitsForTheState(t *testing.T) {
	log := device.NewBridgeLogFixtureForTest(t)
	log.Base(true)
	log.Tick()
	zones := []string{}
	settings := device.DefaultBridgeSettings()
	settings.WaitingNameZones = func() ([]string, []string) { return zones, nil }
	bridgeBridge, err := device.NewBridge(context.Background(), log.EmptyStore(), nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bridgeBridge.Close)
	const client, published, alias = "laptop.acme.ur.example", "blog.acme.ur.example", "laptop.team.ur.example"
	check := func(when string, want ...string) {
		t.Helper()
		zone, ok := bridgeBridge.LocalZone().(connect.WaitingLocalZone)
		if !ok {
			t.Fatalf("%s: no zone that can wait", when)
		}
		for _, name := range []string{client, published, alias, "Laptop.Acme.UR.example.", "acme.ur.example", "notacme.ur.example", "ur.example", "elsewhere.example"} {
			addrs, _, owned, waits := zone.AnswerOrWait(name, 1)
			if waits != slices.Contains(want, name) || waits && (owned || len(addrs) != 0) {
				t.Errorf("%s: %s answered %v, owned %v, waits %v", when, name, addrs, owned, waits)
			}
		}
	}
	waiting := []string{client, published, alias, "Laptop.Acme.UR.example."}
	if err := bridgeBridge.SetPending(log.Pending()); err != nil {
		t.Fatal(err)
	}
	check("pending with no zone known")
	zones = []string{"acme.ur.example", "Team.ur.example."}
	check("pending", waiting...)

	state, stateLog := log.State((&sidecartest.BridgeRulesFixture{Block: "100.80.0.0/16"}).Bytes(), true)
	state.Names = map[string]uint32{"laptop": zoneTestAddress("100.80.1.4")}
	state.NameZones = []string{"acme.ur.example"}
	if err := bridgeBridge.SetState(state, stateLog); err != nil {
		t.Fatal(err)
	}
	check("with a state")
	if _, _, owned := bridgeBridge.LocalZone().Answer(client, 1); !owned {
		t.Error("the state's name is not owned")
	}
	if _, _, owned := bridgeBridge.LocalZone().Answer(published, 1); owned {
		t.Error("a published name is owned")
	}
	if err := bridgeBridge.SetFork(true); err != nil {
		t.Fatal(err)
	}
	check("held pending", waiting...)
	if err := bridgeBridge.SetFork(false); err != nil {
		t.Fatal(err)
	}
	check("let go")
}

// A pending bridge under two zones whose network publishes publishedNames, and whether name waits there.
func testWaitingNames(t *testing.T, publishedNames []string) func(name string) bool {
	t.Helper()
	log := device.NewBridgeLogFixtureForTest(t)
	log.Base(true)
	settings := device.DefaultBridgeSettings()
	settings.WaitingNameZones = func() ([]string, []string) {
		return []string{"acme.ur.example", "team.ur.example"}, publishedNames
	}
	bridgeBridge, err := device.NewBridge(context.Background(), log.EmptyStore(), nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bridgeBridge.Close)
	if err := bridgeBridge.SetPending(log.Pending()); err != nil {
		t.Fatal(err)
	}
	return func(name string) bool {
		t.Helper()
		zone, ok := bridgeBridge.LocalZone().(connect.WaitingLocalZone)
		if !ok {
			t.Fatal("no zone that can wait")
		}
		_, _, owned, waits := zone.AnswerOrWait(name, 1)
		if owned {
			t.Fatalf("%s is owned with no state", name)
		}
		return waits
	}
}

// Before the rules a name that the network's zone publishes passes through as it does with them: under the network's
// zone and its alias, whatever its case, and with what is below it.
func TestBridgeLocalZonePassesAPublishedNameBeforeTheState(t *testing.T) {
	waits := testWaitingNames(t, []string{"blog", "Shop."})
	for _, name := range []string{"blog.acme.ur.example", "blog.team.ur.example", "BLOG.acme.ur.example.", "shop.acme.ur.example", "www.blog.acme.ur.example"} {
		if waits(name) {
			t.Errorf("%s waits, and it is published", name)
		}
	}
}

// Every other name below a zone waits, one that only holds or resembles a published label among them.
func TestBridgeLocalZoneHoldsAnUnpublishedNameBeforeTheState(t *testing.T) {
	waits := testWaitingNames(t, []string{"blog"})
	for _, name := range []string{"laptop.acme.ur.example", "laptop.team.ur.example", "blog2.acme.ur.example", "my-blog.acme.ur.example", "blog.laptop.acme.ur.example"} {
		if !waits(name) {
			t.Errorf("%s passes through, and it is not published", name)
		}
	}
}

// While it isn't known what the zone publishes, everything below it waits.
func TestBridgeLocalZoneHoldsEveryNameWhilePublishedOnesAreUnknown(t *testing.T) {
	waits := testWaitingNames(t, nil)
	for _, name := range []string{"blog.acme.ur.example", "blog.team.ur.example", "laptop.acme.ur.example", "www.blog.acme.ur.example"} {
		if !waits(name) {
			t.Errorf("%s passes through, and it isn't known whether it is published", name)
		}
	}
}

// Zones known before any posture hold nothing back: a device of no network asks as it always did.
func TestBridgeLocalZoneWaitsForNothingWhileLegacy(t *testing.T) {
	settings := device.DefaultBridgeSettings()
	settings.WaitingNameZones = func() ([]string, []string) { return []string{"acme.ur.example"}, nil }
	bridgeBridge, err := device.NewBridge(context.Background(), device.NewBridgeLogFixtureForTest(t).EmptyStore(), nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bridgeBridge.Close)
	zone, ok := bridgeBridge.LocalZone().(connect.WaitingLocalZone)
	if !ok {
		t.Fatal("no zone that can wait")
	}
	if _, _, owned, waits := zone.AnswerOrWait("laptop.acme.ur.example", 1); owned || waits {
		t.Fatalf("owned %v, waits %v", owned, waits)
	}
}
