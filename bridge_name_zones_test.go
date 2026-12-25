//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The zones a device's private names answer under (§12.9), from the network's label table to the state the device role
// enforces and the zone its listing names devices in.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A bridge that compiled before api answered the network's label has no private names; the read that lands makes it
// compile again, under the label's zone and the alias's, and the listing names devices under the label.
func TestPrivateNamesFollowTheNetworksLabel(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	networkId := world.net.networkId
	running, _ := newLabelRefreshSidecar(t, networkId, newTestLabelRefreshClock())
	world.nameZones = running.PrivateNameZones
	component := world.component()
	leg := &sidecarConnectLeg{}
	if err := leg.addComponent(component); err != nil {
		t.Fatal(err)
	}
	running.leg = leg

	// waits for a state handed to the device role after the events before from, and answers its zones
	zonesAfter := func(from int) []string {
		t.Helper()
		world.events.waitFor(t, "a state", func(string) bool {
			return slices.ContainsFunc(world.events.list()[from:], func(event string) bool { return strings.HasPrefix(event, "state ") })
		})
		world.awaitRunTurn(component)
		return component.Compiled().State.GetNameZones()
	}
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	if zones := zonesAfter(0); len(zones) != 0 {
		t.Fatalf("zones before the label: %v", zones)
	}
	if zone := listenersSidecarZone(running); zone != "" {
		t.Fatalf("the listing's zone before the label: %q", zone)
	}

	from := len(world.events.list())
	api, _, requests := newTestLabelRefreshApi(t, testLabelAnswer(networkId, testDaemonLabelA, "team-alpha"))
	refresh := running.NewNetworkLabelRefreshComponent(nil)
	if err := refresh.Attach(&SidecarEnv{Ctx: t.Context(), SidecarApi: api, Log: NewNoopLogger()}); err != nil {
		t.Fatal(err)
	}
	requireLabelRequest(t, requests)
	refresh.Close()
	labelZone, aliasZone := testDaemonLabelA+"."+testLabelRoot, "team-alpha."+testLabelRoot
	if zones := zonesAfter(from); !slices.Equal(zones, []string{labelZone, aliasZone}) {
		t.Fatalf("zones once the label landed: %v", zones)
	}
	if zone := listenersSidecarZone(running); zone != labelZone {
		t.Fatalf("the listing's zone: %q", zone)
	}
}

// The dns component tells whoever hands the zones on of the ones it finds and of each change of the label table, and a
// read from the callback finds it: the label's landing, an alias chosen, and another alias in its place, which leaves
// the retiring one out. A write that changes nothing is not told, a second generation tells each change once, and
// nobody is told after the callback's end or the component's.
func TestNameZonesCallbackFollowsTheLabelTable(t *testing.T) {
	networkId := testConfigId("name zones network")
	running, _ := newLabelRefreshSidecar(t, networkId, newTestLabelRefreshClock())
	labels, err := running.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	told := [][]string{}
	callback := func() { told = append(told, running.PrivateNameZones()) }
	end := running.AddNameZonesCallback(callback)
	component := running.NewDnsComponent().(*dnsComponent)
	component.attach(t.Context(), nil, NewNoopLogger())
	set := func(alias string, retiringAliases ...string) {
		t.Helper()
		if err := labels.SetNetwork(NetworkLabelRow{Root: testLabelRoot, NetworkId: networkId, Label: testDaemonLabelA, Alias: alias, RetiringAliases: retiringAliases}); err != nil {
			t.Fatal(err)
		}
	}
	set("")
	set("")
	set("team-alpha")
	component.attach(t.Context(), nil, NewNoopLogger())
	set("team-omega", "team-alpha")
	end()
	set("")
	end = running.AddNameZonesCallback(callback)
	defer end()
	component.Close()
	set("team-alpha")
	labelZone, aliasZone := testDaemonLabelA+"."+testLabelRoot, "team-alpha."+testLabelRoot
	want := [][]string{{}, {labelZone}, {labelZone, aliasZone}, {labelZone, aliasZone}, {labelZone, "team-omega." + testLabelRoot}}
	if !slices.EqualFunc(told, want, slices.Equal[[]string]) {
		t.Fatalf("the callback read %v, want %v", told, want)
	}
}

// What an app's VPN component is told of the zones its names answer under: the hand-off and the witness, in process and
// from the daemon, name none before the network's label is known and the label's and the alias's once it is.
func TestTheHandOffAndTheWitnessNameTheNetworksZones(t *testing.T) {
	world := newTestForwardingWorld(t)
	networkId := world.networkId()
	// as its enrollment leaves it
	world.sidecar.networkId = &networkId
	labels, _ := testNetworkLabelTable(t)
	dns := newTestDnsClient(t, newTestDnsBlock(&DnsZone{NetworkId: networkId, Root: testLabelRoot, Version: 1}), nil, networkId)
	dns.FeedLabels(labels)
	world.sidecar.dns.client = dns
	witnessed := func() []string {
		t.Helper()
		witness, err := world.sidecar.ForwardingWitness(networkId)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := daemonForwardingMethods(func(*Sidecar) bool { return true }, nil)[1].Handler(context.Background(),
			&DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, NetworkId: networkId, Sidecar: world.sidecar})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		decoded := &DaemonForwardingWitnessReply{}
		if err := json.Unmarshal(encoded, decoded); err != nil || !slices.Equal(decoded.NameZones, witness.NameZones) {
			t.Fatalf("the daemon's witness names %v, the sidecar's %v: %v", decoded.NameZones, witness.NameZones, err)
		}
		return witness.NameZones
	}
	keys := testForwardingKeys("zones")
	if handOff, err := world.sidecar.SetUpForwarding(context.Background(), networkId, keys); err != nil || len(handOff.GetNameZones()) != 0 || len(witnessed()) != 0 {
		t.Fatalf("before the label is known the hand-off names %v (%v)", handOff.GetNameZones(), err)
	}
	if err := labels.SetNetwork(NetworkLabelRow{Root: testLabelRoot, NetworkId: networkId, Label: testDaemonLabelA, Alias: "team-alpha"}); err != nil {
		t.Fatal(err)
	}
	want := []string{testDaemonLabelA + "." + testLabelRoot, "team-alpha." + testLabelRoot}
	if handOff, err := world.sidecar.SetUpForwarding(context.Background(), networkId, keys); err != nil || !slices.Equal(handOff.GetNameZones(), want) {
		t.Fatalf("the hand-off names %v, want %v (%v)", handOff.GetNameZones(), want, err)
	}
	if zones := witnessed(); !slices.Equal(zones, want) {
		t.Fatalf("the witness names %v, want %v", zones, want)
	}
}
