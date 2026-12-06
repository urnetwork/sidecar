//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Discovery publication and committed hides report outcomes without keeping discovery content in Support.

package sidecar

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Includes native discovery in the shared ring and bundle canary pass.
func init() {
	registerSupportLogCanaryDriver("discovery", testDiscoverySupportLogCanary)
}

// Runs the real host component over local routes and a test clock, with the caller's sealed-store fixture.
func newTestDiscoverySupportLogHost(t *testing.T, log *SupportLog, settings *BridgeDiscoverySettings, listed []*BridgeDiscoveryListedEntry) (*BridgeDiscoveryComponent, *discoveryTestClock) {
	t.Helper()
	clock := newDiscoveryTestClock()
	routes := discoveryTestRoutes()
	component, err := NewBridgeDiscoveryComponent(&BridgeDiscoveryArgs{
		Routes:     func() *BridgeDiscoveryRoutes { return routes },
		Reach:      func(Id, netip.AddrPort, string) bool { return true },
		HostLabel:  func() string { return "support-fixture" },
		Listed:     func() []*BridgeDiscoveryListedEntry { return listed },
		Clock:      clock,
		SupportLog: log,
		Settings:   settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	return component, clock
}

// Reads the host view through its watch handler over a synthetic peer.
func testDiscoverySupportLogWatch(t *testing.T, component *BridgeDiscoveryComponent) *protocol.DnsSdWatchResult {
	t.Helper()
	body, err := component.handleWatch(t.Context(), &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: Id{1}}})
	if err != nil {
		t.Fatal(err)
	}
	result := &protocol.DnsSdWatchResult{}
	if err := proto.Unmarshal(body, result); err != nil {
		t.Fatal(err)
	}
	return result
}

// Drives the publication and hide paths with the corpus as listed and hidden instance names.
func testDiscoverySupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	listed := make([]*BridgeDiscoveryListedEntry, 0, len(testSupportLogCanaryStrings))
	for i, canary := range testSupportLogCanaryStrings {
		listed = append(listed, &BridgeDiscoveryListedEntry{Protocol: "tcp", Port: 8000 + uint16(i), Description: canary, Type: "_http._tcp"})
	}
	component, _ := newTestDiscoverySupportLogHost(t, log, nil, listed)
	component.loadState(newDiscoveryTestStore())
	if view := testDiscoverySupportLogWatch(t, component); len(view.GetInstances()) == 0 {
		t.Fatal("the host published no listed instances")
	}
	for _, canary := range testSupportLogCanaryStrings {
		if err := component.Set(DaemonBridgeDiscoveryHide, canary+"._http._tcp", false); err != nil {
			t.Fatal(err)
		}
	}
	component.Close()
}

// Publication starts once the sealed settings are available. Rebuilding the ongoing view only renews it.
func TestBridgeDiscoverySupportLogTracksSettledPublication(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	settings := DefaultBridgeDiscoverySettings()
	listed := []*BridgeDiscoveryListedEntry{{Protocol: "tcp", Port: 8000, Description: "Synthetic service", Type: "_http._tcp"}}
	component, clock := newTestDiscoverySupportLogHost(t, log, settings, listed)
	discoveryTestAwait(t, clock.armed, func(waits int) bool { return 0 < waits })
	if events := testSupportLogEvents(testSupportLogBundle(t, log, nil).Document, "discovery.published"); len(events) != 0 {
		t.Fatal("the host reported publication before reading its sealed settings")
	}
	component.loadState(newDiscoveryTestStore())
	first := testDiscoverySupportLogWatch(t, component)
	if !first.GetServing() || len(first.GetInstances()) != 1 || first.GetInstances()[0].GetName() != "Synthetic service :8000" {
		t.Fatal("the first settled watch did not serve the listed fixture")
	}
	clock.Advance(settings.ListedTtl / 2)
	renewed := testDiscoverySupportLogWatch(t, component)
	if renewed.GetVersion() <= first.GetVersion() || len(renewed.GetInstances()) != 1 {
		t.Fatal("the watch did not renew its active publication")
	}
	component.Close()
	events := testSupportLogEvents(testSupportLogBundle(t, log, nil).Document, "discovery.published")
	if len(events) != 1 || len(events[0].Fields) != 0 {
		t.Fatal("the ring must hold one field-free discovery.published outcome")
	}
}

// Only the newly committed hide adds an outcome. A repeated hide and a limit refusal leave the hidden set as it was.
func TestBridgeDiscoverySupportLogTracksCommittedHide(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	settings := DefaultBridgeDiscoverySettings()
	settings.HideCount = 1
	component, _ := newTestDiscoverySupportLogHost(t, log, settings, nil)
	store := &evsTestFailingStore{SidecarStore: newDiscoveryTestStore()}
	component.loadState(store)
	for range 2 {
		if err := component.Set(DaemonBridgeDiscoveryHide, "445", false); err != nil {
			t.Fatal(err)
		}
	}
	if err := component.Set(DaemonBridgeDiscoveryHide, "446", false); !errors.Is(err, ErrBridgeDiscoveryRefused) {
		t.Fatalf("the hide limit returned %v", err)
	}
	store.failCreates = true
	if err := component.Set(DaemonBridgeDiscoveryHide, DaemonBridgeDiscoveryDevice, false); !errors.Is(err, errBlobTestStore) {
		t.Fatalf("the failed hide save returned %v", err)
	}
	sealed, err := readBridgeDiscoveryState(store)
	if err != nil || sealed.HiddenDevice || !slices.Equal(sealed.HiddenPorts, []string{"tcp/445"}) {
		t.Fatalf("the sealed hide set is %v, error %v", sealed, err)
	}
	events := testSupportLogEvents(testSupportLogBundle(t, log, nil).Document, "discovery.hidden")
	if len(events) != 1 || len(events[0].Fields) != 0 {
		t.Fatal("the ring must hold one field-free discovery.hidden outcome")
	}
}
