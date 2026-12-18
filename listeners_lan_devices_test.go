//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Bridge's lan_devices column (QD-1863): discovery's watch answers joined into the listeners' List rows on a desktop
// viewer, through ur daemon's listeners.view and listeners.watch, over two discovery components on fake dispatchers
// and a fake clock; none on a phone's binding, which holds no DNS-SD view; and the pure join's rules.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Host A's LAN for the column's tests: its own files service; a printer it shares, announcing two services; a scanner it
// shares, whose address A's hook keeps from viewer B; a television it does not share; and a label printer it shares
// behind its map, which reaches it at A's overlay address.
func testListenersLanGathered() []*BridgeDiscoveryGathered {
	own := discoveryTestGathered("Host Files", "_smb._tcp", 445, "Host-A", "198.51.100.2")
	own.Own = true
	return []*BridgeDiscoveryGathered{
		own,
		discoveryTestGathered("Synthetic Printer", "_ipp._tcp", 631, "printer", "198.51.100.20"),
		discoveryTestGathered("Printer Web", "_http._tcp", 80, "printer", "198.51.100.20"),
		discoveryTestGathered("Synthetic Scanner", "_uscan._tcp", 8080, "scanner", "198.51.100.30"),
		discoveryTestGathered("Living Room", "_http._tcp", 80, "television", "198.51.100.40"),
		discoveryTestGathered("Label Printer", "_ipp._tcp", 631, "label-printer", "203.0.113.9"),
	}
}

// Viewer B's listeners beside the discovery world: B, host A with a published list, and device C, which shares
// nothing, each in the config; the component bound with lanDevices as its host's source, nil as a phone binds it.
type testListenersLanWorld struct {
	discovery *discoveryTestWorld
	component *ListenersComponent
	methods   map[string]*DaemonMethod
	otherId   Id

	stateLock sync.Mutex
	// the component OnView tells, once it is made
	told *ListenersComponent
}

// Attach a synthetic watch and optionally expose its answers through the daemon.
func newTestListenersLanWorld(t *testing.T, desktop bool) *testListenersLanWorld {
	t.Helper()
	world := &testListenersLanWorld{otherId: Id{0xC1}}
	hostAddress := netip.MustParseAddr("192.0.2.2")
	world.discovery = newDiscoveryTestWorldOf(t, &discoveryTestWorldOptions{
		hostRoutes: &BridgeDiscoveryRoutes{
			Blocks:    []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			Addresses: []netip.Addr{hostAddress},
			Served:    []BridgeDiscoveryServed{{Prefix: netip.MustParsePrefix("198.51.100.0/24")}},
			Maps: []BridgeDiscoveryMap{{
				Address: hostAddress, Transport: "_tcp", FirstPort: 8631, LastPort: 8631,
				Target: netip.MustParseAddr("203.0.113.9"), TargetPort: 631,
			}},
		},
		gathered: testListenersLanGathered(),
		shares:   []string{"printer", "scanner", "label-printer"},
		// as cli's onView does (bridge_discovery_wire.go)
		onView: func(view []*BridgeDiscoveryViewInstance) {
			world.stateLock.Lock()
			told := world.told
			world.stateLock.Unlock()
			if told != nil {
				told.LanDevicesChanged()
			}
		},
	})
	discovery := world.discovery
	func() {
		discovery.stateLock.Lock()
		defer discovery.stateLock.Unlock()
		// A's hook keeps the scanner's address from B
		discovery.reach = func(viewer Id, address netip.AddrPort, transport string) bool {
			return viewer == discovery.viewerId && address.Addr() != netip.MustParseAddr("198.51.100.30")
		}
	}()
	settings := DefaultListenersSettings()
	clock := newTestEnvelopeClock()
	this := &ListenersViewDevice{SidecarId: discovery.viewerId, ClientName: "viewer-b", Address: netip.MustParseAddr("192.0.2.3")}
	host := &ListenersViewDevice{SidecarId: discovery.hostId, ClientName: "host-a", Address: netip.MustParseAddr("192.0.2.2"),
		State: &bridge.BridgeState{}}
	other := &ListenersViewDevice{SidecarId: world.otherId, ClientName: "device-c", Address: netip.MustParseAddr("192.0.2.4"),
		State: &bridge.BridgeState{}}
	file := func(device *ListenersViewDevice) *ListenersFileRead {
		data, err := MarshalListenersFile(&protocol.ListenersFile{V: ListenersFileVersion, Sidecar: device.SidecarId.Bytes(),
			Updated: clock.Now().UnixMilli()}, settings)
		if err != nil {
			t.Fatal(err)
		}
		return &ListenersFileRead{SidecarId: device.SidecarId, Data: data, Signer: device.SidecarId, Version: 1}
	}
	component, err := NewListenersComponent(&ListenersComponentArgs{
		SidecarId:   func() (Id, bool) { return discovery.viewerId, true },
		Settings:    settings,
		Clock:       clock,
		ViewNetwork: &testListenersToolNetwork{config: &ListenersViewConfig{Devices: []*ListenersViewDevice{this, host, other}}},
		ViewFiles: &testListenersToolFiles{repoId: NewId(), log: &testListenersToolLog{},
			reads: []*ListenersFileRead{file(host), file(other)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	bound := &ListenersHost{Labels: &testListenersToolLabels{}}
	if desktop {
		// what BindListenersDaemon binds from the network's discovery
		bound.LanDevices = discovery.viewer.LanDevices
	}
	unbind, err := component.Bind(bound)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unbind)
	world.component = component
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.told = component
	}()
	world.methods = map[string]*DaemonMethod{}
	for _, method := range NewDaemonListeners(&DaemonListenersArgs{
		Component: func(*DaemonCall) (*ListenersComponent, error) { return component, nil },
	}).Methods() {
		world.methods[method.Name] = method
	}
	discovery.attach()
	discovery.awaitView("[Host Files@192.0.2.2:445 Label Printer@192.0.2.2:8631 Printer Web@198.51.100.20:80 " +
		"Synthetic Printer@198.51.100.20:631]")
	return world
}

// Calls ur daemon's listeners method name with params, as a control caller.
func (self *testListenersLanWorld) call(t *testing.T, ctx context.Context, name string, params any) any {
	t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := self.methods[name].Handler(ctx, &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: data})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return reply
}

// listeners.view's answer, as the desktop app's remote backend reads its JSON, and that JSON.
func (self *testListenersLanWorld) view(t *testing.T) (*ListenersAppList, []byte) {
	t.Helper()
	raw, err := json.Marshal(self.call(t, context.Background(), DaemonMethodListenersView, &DaemonListenersViewParams{}))
	if err != nil {
		t.Fatal(err)
	}
	list := &ListenersAppList{}
	if err := json.Unmarshal(raw, list); err != nil {
		t.Fatal(err)
	}
	return list, raw
}

// The row of sidecarId in list, failing where it has none.
func testListenersLanRow(t *testing.T, list *ListenersAppList, sidecarId Id) *ListenersAppDevice {
	t.Helper()
	for _, device := range list.Devices {
		if device.Sidecar == sidecarId.String() {
			return device
		}
	}
	t.Fatalf("no row for %s", sidecarId)
	return nil
}

// A's rows as "<name>@<address>".
func testListenersLanText(devices []*ListenersAppLanDevice) []string {
	text := []string{}
	for _, device := range devices {
		text = append(text, device.Name+"@"+device.Address)
	}
	return text
}

// A desktop viewer whose daemon's discovery watches host A: listeners.view's row for A gains lan_devices, one a shared
// device, the printer once for its two services and the label printer at A's overlay address, where A's map reaches it;
// the scanner, which A's hook keeps from B, and the television, which A's person did not share, are left out, as are
// A's own files; B's own row and C's carry none. A change of A's LAN reaches listeners.watch, whose cursor moves, and the
// next view drops the printer.
func TestListenersLanDevicesFromDiscoverysWatch(t *testing.T) {
	world := newTestListenersLanWorld(t, true)
	discovery := world.discovery
	list, raw := world.view(t)
	host := testListenersLanRow(t, list, discovery.hostId)
	if want := []string{"label-printer@192.0.2.2", "printer@198.51.100.20"}; !slices.Equal(testListenersLanText(host.LanDevices), want) {
		t.Fatalf("host A's lan_devices %v, expected %v", testListenersLanText(host.LanDevices), want)
	}
	if this := testListenersLanRow(t, list, discovery.viewerId); len(this.LanDevices) != 0 {
		t.Fatal("this device's row took lan_devices")
	}
	if other := testListenersLanRow(t, list, world.otherId); len(other.LanDevices) != 0 {
		t.Fatal("a device that shares nothing took lan_devices")
	}
	if !bytes.Contains(raw, []byte(`"lan_devices":[{"name":"label-printer","address":"192.0.2.2"},{"name":"printer","address":"198.51.100.20"}]`)) ||
		bytes.Contains(raw, []byte("scanner")) || bytes.Contains(raw, []byte("television")) || bytes.Contains(raw, []byte("Host Files")) {
		t.Fatalf("the answer's JSON: %s", raw)
	}

	first, ok := world.call(t, context.Background(), DaemonMethodListenersWatch, &DaemonListenersWatchParams{}).(*DaemonListenersWatchReply)
	if !ok || first.Cursor == "" {
		t.Fatalf("the first watch answered %+v", first)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(time.Minute))
	defer cancel()
	replies := make(chan any, 1)
	go func() {
		data, _ := json.Marshal(&DaemonListenersWatchParams{Cursor: first.Cursor})
		reply, err := world.methods[DaemonMethodListenersWatch].Handler(ctx, &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: data})
		if err != nil {
			replies <- err
			return
		}
		replies <- reply
	}()
	// the printer leaves A's LAN: A's held watch answers B, B's view drops it and its OnView tells the listeners
	gathered := slices.DeleteFunc(testListenersLanGathered(), func(item *BridgeDiscoveryGathered) bool {
		return item.HostName == "printer.local."
	})
	discovery.gatherer.set(gathered...)
	discovery.awaitView("[Host Files@192.0.2.2:445 Label Printer@192.0.2.2:8631]")
	var reply any
	select {
	case reply = <-replies:
	case <-ctx.Done():
		t.Fatal("listeners.watch did not answer the view's change")
	}
	moved, ok := reply.(*DaemonListenersWatchReply)
	if !ok || !moved.Changed || moved.Cursor == first.Cursor {
		t.Fatalf("listeners.watch answered %+v", reply)
	}
	list, _ = world.view(t)
	if got := testListenersLanText(testListenersLanRow(t, list, discovery.hostId).LanDevices); !slices.Equal(got, []string{"label-printer@192.0.2.2"}) {
		t.Fatalf("after the printer left, host A's lan_devices %v", got)
	}
}

// A phone binds no DNS-SD view (§17.7.1's Later): the same network's list, with discovery's view in hand beside it,
// carries no lan_devices on any row.
func TestListenersLanDevicesAbsentOnAPhone(t *testing.T) {
	world := newTestListenersLanWorld(t, false)
	list, raw := world.view(t)
	if bytes.Contains(raw, []byte("lan_devices")) {
		t.Fatalf("a phone's list carries lan_devices: %s", raw)
	}
	if host := testListenersLanRow(t, list, world.discovery.hostId); len(host.LanDevices) != 0 {
		t.Fatal("host A's row took lan_devices on a phone")
	}
}

// The join's rules on a view: a host's own instances left out, one row a host label and address, sorted by name and then
// address by value, a row whose TTL ran out, an instance with no label or an IPv6 address left out, and each host apart.
func TestBridgeDiscoveryLanDevicesOf(t *testing.T) {
	now := discoveryTestNow
	hostA, hostB := Id{0xA1}, Id{0xA2}
	instance := func(host Id, label string, address string, own bool, expires time.Time) *BridgeDiscoveryViewInstance {
		return &BridgeDiscoveryViewInstance{HostSidecarId: host, HostLabel: label, Address: netip.MustParseAddr(address),
			Own: own, Expires: expires, Name: label + " service", Service: "_http._tcp", Port: 80}
	}
	later := now.Add(time.Minute)
	view := []*BridgeDiscoveryViewInstance{
		instance(hostA, "host-a", "192.0.2.2", true, later),
		instance(hostA, "printer", "198.51.100.20", false, later),
		instance(hostA, "printer", "198.51.100.20", false, later.Add(time.Minute)),
		instance(hostA, "camera", "198.51.100.100", false, later),
		instance(hostA, "camera", "198.51.100.9", false, later),
		instance(hostA, "lapsed", "198.51.100.30", false, now),
		instance(hostA, "", "198.51.100.31", false, later),
		instance(hostA, "v6", "2001:db8::31", false, later),
		nil,
		instance(hostB, "nas", "203.0.113.5", false, later),
	}
	devices := bridgeDiscoveryLanDevicesOf(view, now)
	if len(devices) != 2 {
		t.Fatalf("hosts %d, expected 2", len(devices))
	}
	if got, want := testListenersLanText(devices[hostA]), []string{"camera@198.51.100.9", "camera@198.51.100.100", "printer@198.51.100.20"}; !slices.Equal(got, want) {
		t.Fatalf("host A %v, expected %v", got, want)
	}
	if got := testListenersLanText(devices[hostB]); !slices.Equal(got, []string{"nas@203.0.113.5"}) {
		t.Fatalf("host B %v", got)
	}
	if devices := bridgeDiscoveryLanDevicesOf(nil, now); len(devices) != 0 {
		t.Fatal("an empty view joined devices")
	}
}
