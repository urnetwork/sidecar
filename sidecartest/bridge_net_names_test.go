//go:build !sidecar_http && !ios_extension

// The network's private names on an app host (§12.9; owner decision 85): the device role answers them from what the
// host's own Forwarder compiles, under the zones the app hands over.

package sidecartest_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The app host's device role takes no name before the hand-over; after it the host's client name answers its overlay
// address, after a change of the alias under the new one alone; a restarted Forwarder keeps the zones, so a rename
// answers with no app running; and a client name the zone publishes leaves the table. A host no device has is never
// taken.
func TestAppHostAnswersThePrivateNamesOfTheZonesHandedOver(t *testing.T) {
	const client, renamed, labelZone = "phone", "tablet", "a7q2m9x4k1.users.example"
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := sidecartest.NewBridgeNet(t, net, nil)
	t.Cleanup(world.Close)
	device := world.AddDevice("host")
	name := func(client string) {
		t.Helper()
		names, err := proto.Marshal(&protocol.ConfigNameTable{Names: []*protocol.ConfigName{{SidecarId: device.SidecarId().Bytes(), Name: client}}})
		if err != nil {
			t.Fatal(err)
		}
		world.Admission().SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			return head.WithFile(sidecar.ConfigHeadNamesPath, names)
		})
	}
	name(client)
	address := netip.AddrFrom4([4]byte{100, 80, 1, 14})
	host := world.StartAppHost(device, &sidecartest.BridgeNetAppHostSettings{Address: address})
	t.Cleanup(host.Close)

	changed := make(chan struct{}, 1)
	defer host.Bridge.AddChangeCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})()
	// whether the device takes the query for name, and whether it answers the host's address
	answer := func(name string) (taken bool, addressed bool) {
		zone := host.Bridge.LocalZone()
		if zone == nil {
			return false, false
		}
		addrs, _, owned := zone.Answer(name, 1)
		return owned, slices.Equal(addrs, []netip.Addr{address})
	}
	await := func(what string, done func() bool) {
		t.Helper()
		deadline := time.After(world.Settings().WaitTimeout)
		for !done() {
			select {
			case <-changed:
			case <-deadline:
				t.Fatalf("%s: the device's names under %v; forwarder %+v", what, host.Bridge.Decision().BridgeState.GetNameZones(), host.Forwarder().Status())
			}
		}
	}

	if taken, _ := answer(client + "." + labelZone); taken {
		t.Fatal("a name was taken before any zone was handed over")
	}
	const alias, nextAlias = "team.users.example", "crew.users.example"
	host.HandNameZones(&sidecar.BridgeNameZones{Zones: []string{labelZone, alias}})
	await("the hand-over", func() bool {
		_, underLabel := answer(client + "." + labelZone)
		_, underAlias := answer(client + "." + alias)
		return underLabel && underAlias
	})
	if taken, _ := answer("www." + labelZone); taken {
		t.Fatal("a host no device has was taken from the public zone")
	}

	host.HandNameZones(&sidecar.BridgeNameZones{Zones: []string{labelZone, nextAlias}})
	await("another alias", func() bool {
		_, underNext := answer(client + "." + nextAlias)
		taken, _ := answer(client + "." + alias)
		return underNext && !taken
	})

	// the app is gone, and the restarted Forwarder compiles a rename under the zones it kept
	host.RestartForwarder(nil)
	name(renamed)
	host.Hint()
	await("a rename after a restart", func() bool {
		_, underAlias := answer(renamed + "." + nextAlias)
		taken, _ := answer(client + "." + nextAlias)
		return underAlias && !taken
	})

	host.HandNameZones(&sidecar.BridgeNameZones{Zones: []string{labelZone, nextAlias}, PublishedNames: []string{renamed}})
	await("the name published", func() bool {
		taken, _ := answer(renamed + "." + labelZone)
		return !taken
	})
}
