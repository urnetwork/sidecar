//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// One hide set for both views (D-LSTN-12; DESIGN-COMPUTE §26.6; LSTN-M13-13) on a daemon: the listeners' labels joined
// with discovery's sealed set, a hide written by either command read by both, an unhide clearing both, the device read
// hidden and nothing written while discovery has not read its set; and a daemon forward's entry, named by the compile.

package sidecar

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A discovery component on a test store, its hide set's changes recorded, read or not yet.
func newTestListenersDiscovery(t *testing.T, loaded bool) (*BridgeDiscoveryComponent, *[]bool, *sync.Mutex) {
	t.Helper()
	changes := []bool{}
	changesLock := &sync.Mutex{}
	discovery, err := NewBridgeDiscoveryComponent(&BridgeDiscoveryArgs{
		SidecarId: Id{0xB1},
		Clock:     newTestEnvelopeClock(),
		HidesChanged: func(hidden bool) {
			changesLock.Lock()
			defer changesLock.Unlock()
			changes = append(changes, hidden)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(discovery.Close)
	if loaded {
		discovery.loadState(newDiscoveryTestStore())
	}
	return discovery, &changes, changesLock
}

// The joined store over discovery and fresh labels of the listeners' own.
func newTestListenersDiscoveryLabels(t *testing.T, discovery *BridgeDiscoveryComponent) *listenersDiscoveryLabels {
	t.Helper()
	own, err := OpenListenersLabels(newDiscoveryTestStore(), DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	return &listenersDiscoveryLabels{own: own, discovery: discovery}
}

// A hide by ur listeners lands in discovery's set, which ur bridge discovery reads; a hide by ur bridge discovery hide
// is the list's too and tells the listeners at once; an unhide clears both; a hide the listeners kept on their own
// before the join still hides; labels stay the listeners' own.
func TestListenersDaemonHidesAreDiscoverysOneSet(t *testing.T) {
	discovery, changes, changesLock := newTestListenersDiscovery(t, true)
	labels := newTestListenersDiscoveryLabels(t, discovery)
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	if !labels.LabelsReady() || labels.HidesDevice() || labels.HidesPort(tcp, 445) {
		t.Fatal("a fresh set hides something")
	}
	// ur listeners hide 445: in discovery's set
	if err := labels.SetHidden(tcp, 445, true); err != nil {
		t.Fatal(err)
	}
	if !discovery.HidesPort("tcp", 445) || !labels.HidesPort(tcp, 445) || labels.HidesPort(udp, 445) {
		t.Error("ur listeners hide 445 is not discovery's")
	}
	// ur bridge discovery hide 51820/udp: the list's too, and the listeners told
	if err := discovery.Set(DaemonBridgeDiscoveryHide, "51820/udp", false); err != nil {
		t.Fatal(err)
	}
	if !labels.HidesPort(udp, 51820) {
		t.Error("ur bridge discovery hide is not the list's")
	}
	// ur listeners unhide 445 clears it in discovery
	if err := labels.SetHidden(tcp, 445, false); err != nil {
		t.Fatal(err)
	}
	if discovery.HidesPort("tcp", 445) || labels.HidesPort(tcp, 445) {
		t.Error("the unhide left 445 hidden")
	}
	// the device whole, both ways
	if err := labels.SetDeviceHidden(true); err != nil {
		t.Fatal(err)
	}
	if hidden, ready := discovery.HidesDevice(); !hidden || !ready || !labels.HidesDevice() {
		t.Error("the device's hide is not discovery's")
	}
	if err := discovery.Set(DaemonBridgeDiscoveryHide, DaemonBridgeDiscoveryDevice, true); err != nil {
		t.Fatal(err)
	}
	if labels.HidesDevice() {
		t.Error("discovery's unhide of the device did not reach the list")
	}
	func() {
		changesLock.Lock()
		defer changesLock.Unlock()
		if !slices.Equal(*changes, []bool{true, true, false, true, false}) {
			t.Errorf("the listeners were told %v", *changes)
		}
	}()
	// a hide the listeners kept alone before the join still hides, and its unhide clears both
	if err := labels.own.SetHidden(tcp, 8080, true); err != nil {
		t.Fatal(err)
	}
	if !labels.HidesPort(tcp, 8080) {
		t.Error("the listeners' own earlier hide is not read")
	}
	if err := labels.SetHidden(tcp, 8080, false); err != nil {
		t.Fatal(err)
	}
	if labels.HidesPort(tcp, 8080) || labels.own.HidesPort(tcp, 8080) {
		t.Error("the unhide left the listeners' own hide")
	}
	// labels are the listeners' own
	if err := labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "shop", Type: "_http._tcp"}); err != nil {
		t.Fatal(err)
	}
	if label, ok := labels.Label(tcp, 3000); !ok || label.Text != "shop" {
		t.Errorf("the label %v %t", label, ok)
	}
}

// While discovery has not read its set, the join reads the device hidden and holds every write back, and a hide
// cannot be written to it; once read, the set is in hand and the listeners are told.
func TestListenersDaemonHidesWaitForDiscoverysSet(t *testing.T) {
	discovery, changes, changesLock := newTestListenersDiscovery(t, false)
	labels := newTestListenersDiscoveryLabels(t, discovery)
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	if labels.LabelsReady() || !labels.HidesDevice() {
		t.Fatal("an unread set does not hold the device back")
	}
	if !listenersLabelsReady(labels.own) {
		t.Error("a store that does not say reads not ready")
	}
	if listenersLabelsReady(labels) {
		t.Error("the component would write over an unread set")
	}
	if err := labels.SetHidden(tcp, 445, true); err == nil {
		t.Error("a hide written to an unread set")
	}
	discovery.loadState(newDiscoveryTestStore())
	if !labels.LabelsReady() || labels.HidesDevice() {
		t.Error("the set read is not in hand")
	}
	// Attach tells the listeners the set is in hand; loadState alone tells no one
	func() {
		changesLock.Lock()
		defer changesLock.Unlock()
		if len(*changes) != 0 {
			t.Errorf("told %v", *changes)
		}
	}()
}

// A daemon forward's entry: its listener's port and binds, its end, and its to by the compile's name for the target,
// else the target's sidecar id; none for a forward with no listener.
func TestListenersDaemonForwardEntries(t *testing.T) {
	target := NewId()
	state := &bridge.BridgeState{Names: map[string]uint32{"db1": 0x64400007}}
	rules := &bridge.BridgeRules{Entries: []*bridge.BridgeRuleEntry{{
		Prefix: &bridge.BridgeIpv4Prefix{Address: 0x64400007, Length: 32},
		Kind:   bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK,
		Links:  []*bridge.BridgeRuleLink{{TargetSidecarId: target.Bytes()}},
	}}}
	end := time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)
	forward := &DaemonBridgeForwardStatus{Target: target, Protocol: "tcp", Port: 5432, LocalPort: 15432,
		LocalAddresses: []string{"0.0.0.0:15432", "[::]:15432"}, ExpiresMs: end.UnixMilli()}
	listed := listenersForwardOf(forward, state, rules)
	if listed == nil || listed.To != "db1:5432" || listed.Port != 15432 || !listed.Until.Equal(end) ||
		listed.Protocol != protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP ||
		!slices.Equal(listed.Binds, []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::")}) {
		t.Errorf("the forward %+v", listed)
	}
	// a target the compile names no address for
	other := *forward
	other.Target = NewId()
	if listed := listenersForwardOf(&other, state, rules); listed == nil || listed.To != other.Target.String()+":5432" {
		t.Errorf("an unnamed target %+v", listed)
	}
	// a listener not yet bound, and a protocol the list does not take
	for _, refused := range []*DaemonBridgeForwardStatus{{Target: target, Protocol: "tcp", Port: 5432}, {Target: target, Protocol: "icmp", Port: 5432, LocalPort: 1}} {
		if listed := listenersForwardOf(refused, state, rules); listed != nil {
			t.Errorf("a forward listed %+v", listed)
		}
	}
}
