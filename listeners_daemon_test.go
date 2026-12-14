//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's listeners (LSTN-M13-13; DESIGN-COMPUTE §26.6, §26.10): the methods `ur listeners` calls over a world's
// component, the person's acts refused unconfirmed, from MCP and under a harness while a hide is taken from anyone;
// the listing's groups, own view and one device; the status's waits and fixes; and a person's port.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The daemon's listeners methods over world's component, whose harness check answers harness.
func testListenersDaemonMethods(world *testListenersWorld, harness *bool) map[string]*sidecar.DaemonMethod {
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range sidecar.NewDaemonListeners(&sidecar.DaemonListenersArgs{
		Component:       func(call *sidecar.DaemonCall) (*sidecar.ListenersComponent, error) { return world.component, nil },
		HarnessAncestor: func(ctx context.Context, call *sidecar.DaemonCall) bool { return *harness },
	}).Methods() {
		methods[method.Name] = method
	}
	return methods
}

// One call of a method with params, from a control session confirmed or not, or an MCP session.
func testListenersDaemonCall(t *testing.T, method *sidecar.DaemonMethod, params any, confirmed bool, mode string) (any, error) {
	t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "" {
		mode = sidecar.DaemonModeControl
	}
	return method.Handler(context.Background(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: mode}, Params: data, Confirmed: confirmed})
}

// §26.6: label, unhide, a device's unhide and the first list's confirmation are the person's own acts, Confirm methods
// refused unconfirmed, from MCP and under a harness, and taken confirmed; a hide is taken from any caller.
func TestDaemonListenersRefusesThePersonsActsUnconfirmedOrUnderAHarness(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{desktop: true, ack: testListenersPersonAck})
	harness := false
	methods := testListenersDaemonMethods(world, &harness)
	for _, name := range []string{sidecar.DaemonMethodListenersLabel, sidecar.DaemonMethodListenersUnhide, sidecar.DaemonMethodListenersConfirm} {
		if !methods[name].Confirm {
			t.Errorf("%s is no Confirm method", name)
		}
	}
	for _, name := range []string{sidecar.DaemonMethodListenersList, sidecar.DaemonMethodListenersHide, sidecar.DaemonMethodListenersHideDevice,
		sidecar.DaemonMethodListenersRefresh, sidecar.DaemonMethodListenersStatus} {
		if methods[name].Confirm || !methods[name].Network {
			t.Errorf("%s: confirm %t, network %t", name, methods[name].Confirm, methods[name].Network)
		}
	}
	acts := []struct {
		method string
		params any
	}{
		{method: sidecar.DaemonMethodListenersLabel, params: &sidecar.DaemonListenersLabelParams{Port: "3000", Text: "shop"}},
		{method: sidecar.DaemonMethodListenersUnhide, params: &sidecar.DaemonListenersPortParams{Port: "3000"}},
		{method: sidecar.DaemonMethodListenersHideDevice, params: &sidecar.DaemonListenersHideDeviceParams{Hidden: false}},
		{method: sidecar.DaemonMethodListenersConfirm, params: &sidecar.DaemonListenersConfirmParams{}},
	}
	for _, act := range acts {
		if _, err := testListenersDaemonCall(t, methods[act.method], act.params, false, ""); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("%s unconfirmed: %v", act.method, err)
		}
		if _, err := testListenersDaemonCall(t, methods[act.method], act.params, true, sidecar.DaemonModeMcp); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("%s from MCP: %v", act.method, err)
		}
		harness = true
		if _, err := testListenersDaemonCall(t, methods[act.method], act.params, true, ""); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("%s under a harness: %v", act.method, err)
		}
		harness = false
	}
	if world.component.Confirmed() {
		t.Fatal("a refused confirmation confirmed")
	}
	// a hide, of a port or the device, from any caller: unconfirmed, and under a harness
	harness = true
	if _, err := testListenersDaemonCall(t, methods[sidecar.DaemonMethodListenersHide], &sidecar.DaemonListenersPortParams{Port: "3000/udp"}, false, ""); err != nil {
		t.Errorf("a hide unconfirmed: %v", err)
	}
	if _, err := testListenersDaemonCall(t, methods[sidecar.DaemonMethodListenersHideDevice], &sidecar.DaemonListenersHideDeviceParams{Hidden: true}, false, ""); err != nil {
		t.Errorf("a device's hide unconfirmed: %v", err)
	}
	harness = false
	// the person's own acts, confirmed
	for _, act := range acts {
		if _, err := testListenersDaemonCall(t, methods[act.method], act.params, true, ""); err != nil {
			t.Errorf("%s confirmed: %v", act.method, err)
		}
	}
	if !world.component.Confirmed() {
		t.Error("the confirmed act did not confirm")
	}
	// a port a person cannot have meant
	for _, port := range []string{"", "0", "70000", "x", "22/sctp"} {
		if _, err := testListenersDaemonCall(t, methods[sidecar.DaemonMethodListenersHide], &sidecar.DaemonListenersPortParams{Port: port}, false, ""); !errors.Is(err, sidecar.ErrDaemonListenersParams) {
			t.Errorf("port %q: %v", port, err)
		}
	}
}

// listeners.list: this device's entries, its own view only with all, another device's entries with this device's badge
// and its description as the listing device's words; one device by its name; a name no device holds not found.
func TestDaemonListenersListsEachDevice(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     testListenersPersonAck,
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"), testListenersProgramSocket("127.0.0.1", 6379, "redis-server")},
	})
	world.sync()
	desktop := &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: "desktop", PrivateName: "desktop.net.ur.example",
		MemberId: sidecar.NewId(), Address: netip.MustParseAddr("100.64.0.4")}
	func() {
		world.viewNetwork.stateLock.Lock()
		defer world.viewNetwork.stateLock.Unlock()
		world.viewNetwork.config.Devices = append(world.viewNetwork.config.Devices, desktop)
	}()
	data, err := sidecar.MarshalListenersFile(&protocol.ListenersFile{V: sidecar.ListenersFileVersion, Sidecar: desktop.SidecarId.Bytes(),
		Updated: world.clock.Now().UnixMilli(), Entries: []*protocol.ListenersEntry{testListenersViewSocket(8080, "node")}}, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.viewFiles.write(desktop.SidecarId, desktop.SidecarId, data)
	harness := false
	methods := testListenersDaemonMethods(world, &harness)
	list := func(params *sidecar.DaemonListenersListParams) *sidecar.DaemonListenersListReply {
		t.Helper()
		reply, err := testListenersDaemonCall(t, methods[sidecar.DaemonMethodListenersList], params, false, "")
		if err != nil {
			t.Fatal(err)
		}
		return reply.(*sidecar.DaemonListenersListReply)
	}
	ports := func(device *sidecar.DaemonListenersDevice) []uint32 {
		held := []uint32{}
		for _, entry := range device.Entries {
			held = append(held, entry.Port)
		}
		return held
	}
	reply := list(&sidecar.DaemonListenersListParams{})
	if len(reply.Devices) != 2 || reply.Devices[0].Group != string(sidecar.ListenersGroupThisDevice) || reply.Devices[1].ClientName != "desktop" {
		t.Fatalf("devices %+v", reply.Devices)
	}
	if held := ports(reply.Devices[0]); !slices.Equal(held, []uint32{5432}) {
		t.Errorf("this device without all: %v", held)
	}
	other := reply.Devices[1]
	if len(other.Entries) != 1 || other.Entries[0].Endpoint != "100.64.0.4:8080" || other.Entries[0].ListingDeviceDescription != "node" ||
		other.Entries[0].Named != "desktop.net.ur.example:8080" || other.Entries[0].Badge == nil || other.Address != "100.64.0.4" {
		t.Errorf("the desktop's entry %+v", other.Entries)
	}
	encoded, err := json.Marshal(other)
	if err != nil || !strings.Contains(string(encoded), `"listing_device_description":"node"`) {
		t.Errorf("the JSON marks the description as the listing device's words: %s %v", encoded, err)
	}
	if held := ports(list(&sidecar.DaemonListenersListParams{All: true}).Devices[0]); !slices.Equal(held, []uint32{5432, 6379}) {
		t.Errorf("this device with all: %v", held)
	}
	for _, name := range []string{"desktop", "DESKTOP.net.ur.example", desktop.SidecarId.String()} {
		if only := list(&sidecar.DaemonListenersListParams{Device: name}); len(only.Devices) != 1 || only.Devices[0].SidecarId != desktop.SidecarId {
			t.Errorf("%s alone: %+v", name, only.Devices)
		}
	}
	for _, method := range []string{sidecar.DaemonMethodListenersList, sidecar.DaemonMethodListenersRefresh} {
		if _, err := testListenersDaemonCall(t, methods[method], &sidecar.DaemonListenersListParams{Device: "nowhere"}, false, ""); !errors.Is(err, sidecar.ErrListenersDeviceNotFound) {
			t.Errorf("%s of a device no one names so: %v", method, err)
		}
	}
}

// listeners.status names what a device waits for and how its person ends the wait (§26.6), the publishing one none.
func TestDaemonListenersStatusNamesTheWaitAndItsFix(t *testing.T) {
	for _, c := range []struct {
		status  *sidecar.ListenersPublishStatus
		waits   string
		fix     string
		message string
	}{
		{status: &sidecar.ListenersPublishStatus{}, waits: "its bridge", fix: "ur daemon"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE},
			waits: "acknowledgment of listeners:publish", fix: "ur disclosures ack listeners:publish"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, Network: true, Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE},
			waits: "for the network", fix: "--network"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK},
			waits: "for the network", fix: "--network"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE},
			waits: "own first list", fix: "ur listeners"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN},
			waits: "hid this device", fix: "ur listeners unhide device"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK},
			waits: "listeners block", fix: "policy"},
		{status: &sidecar.ListenersPublishStatus{Bound: true, ListedCount: 2}},
	} {
		reply := sidecar.DaemonListenersStatusOf(c.status)
		if !strings.Contains(reply.Waits, c.waits) || !strings.Contains(reply.Fix, c.fix) || (c.waits == "") != (reply.Waits == "") {
			t.Errorf("%+v: waits %q, fix %q", c.status, reply.Waits, reply.Fix)
		}
	}
}

// A port as a person writes it.
func TestParseListenersPort(t *testing.T) {
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	for _, c := range []struct {
		text  string
		proto protocol.ListenersProtocol
		port  uint16
	}{
		{text: "5432", proto: tcp, port: 5432},
		{text: "5432/tcp", proto: tcp, port: 5432},
		{text: "51820/udp", proto: udp, port: 51820},
		{text: "65535", proto: tcp, port: 65535},
	} {
		proto, port, err := sidecar.ParseListenersPort(c.text)
		if err != nil || proto != c.proto || port != c.port {
			t.Errorf("%q: %v %d %v", c.text, proto, port, err)
		}
	}
	for _, text := range []string{"", "0", "65536", "-1", "5432/sctp", "device", "5432/UDP", " 5432"} {
		if _, _, err := sidecar.ParseListenersPort(text); !errors.Is(err, sidecar.ErrDaemonListenersParams) {
			t.Errorf("%q: %v", text, err)
		}
	}
}
