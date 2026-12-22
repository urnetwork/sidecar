//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The zones a device's private names answer under (§12.9), from the network's label table to the state the device role
// enforces and the zone its listing names devices in.

package sidecar

import (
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
