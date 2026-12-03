// What a bridge's status carries for the listeners list (LSTN-M13-14; DESIGN-COMPUTE §26.5's own state): this host's
// maps, each with its ports, target and end, which an app's sidecar role reads from its VPN component.

package device_test

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The fixture's three maps in the status: a TCP port to the host itself, a TCP range to a LAN address with an end, and
// an ICMP map, which names no port.
func TestBridgeStatusCarriesItsMaps(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.UnixMilli(bridgeRulesTestTimeMs))
	store := device.EnforcingPostureStoreForTest(t, bridgeRulesTestFixture().Bytes(), true)
	status := bridgeTestNew(t, store, bridgeTestSettings(clock)).Status()
	want := []device.BridgeMapStatus{
		{Protocol: 6, Ports: []device.BridgeMapPortRange{{First: 5432, Last: 5432}}, Target: netip.MustParseAddr("127.0.0.1"), TargetPort: 5432},
		{Protocol: 6, Ports: []device.BridgeMapPortRange{{First: 8000, Last: 8010}}, Target: netip.MustParseAddr("198.51.100.20"), TargetPort: 9000,
			Expires: time.UnixMilli(bridgeRulesTestTimeMs + bridgeRulesTestHourMs)},
		{Protocol: 1, Ports: []device.BridgeMapPortRange{}, Target: netip.MustParseAddr("198.51.100.20")},
	}
	if len(status.Maps) != status.MapCount || !reflect.DeepEqual(status.Maps, want) {
		t.Fatalf("the maps %+v", status.Maps)
	}
	// a device with no state has none
	if legacy := bridgeTestNew(t, device.EmptyPostureStoreForTest(), nil).Status(); len(legacy.Maps) != 0 {
		t.Fatalf("a legacy device's maps %+v", legacy.Maps)
	}
}
