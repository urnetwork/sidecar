//go:build !ios_extension && !sidecar_http && !js

// The apps' listeners (LSTN-M13-14; DESIGN-COMPUTE §26.4, §26.5, §26.6, §26.8, §26.10): an app device's list from its VPN
// component's report, the openable mark judged by port and label, §26.8's List answer over a view, and
// listeners:publish's request at its moments.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An app device (R-LSTN-9, §26.5's own state) lists the forwards and maps its VPN component reports, and no socket: a
// forward with its destination, bind and end, which the listed set never holds (Q-LSTN-4); a map with its target and
// end, which it does; an every-port map left out.
func TestListenersAppListsItsVpnComponentsForwardsAndMaps(t *testing.T) {
	settings := sidecar.DefaultListenersSettings()
	now := sidecartest.DefaultClockStart()
	until := now.Add(time.Hour)
	inputs := sidecar.ListenersAppInputsOf(&sidecar.ListenersAppStatus{
		Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
		Maps: []*sidecar.ListenersAppMap{
			{Protocol: 6, FirstPort: 8000, LastPort: 8000, Target: netip.MustParseAddr("192.0.2.20"), TargetPort: 8000, Until: until},
			{Protocol: 6, Target: netip.MustParseAddr("192.0.2.21")},
		},
		Forwards: []*sidecar.ListenersForward{{
			Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 15432, Binds: []netip.Addr{netip.MustParseAddr("0.0.0.0")},
			To: "db1:5432", Until: until,
		}},
	})
	if !slices.Equal(inputs.LocalAddresses, []netip.Addr{netip.MustParseAddr("100.64.0.9")}) || len(inputs.Maps) != 1 || inputs.Dump != nil {
		t.Fatalf("the inputs: %+v", inputs)
	}
	inputs.SidecarId, inputs.Now = sidecar.NewId(), now
	list := sidecar.BuildListenersList(inputs, settings)
	entries := list.File.GetEntries()
	if len(entries) != 2 {
		t.Fatalf("the list: %v", list.File)
	}
	mapEntry, forward := entries[0], entries[1]
	if mapEntry.GetKind() != protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP || mapEntry.GetPort() != 8000 ||
		mapEntry.GetTarget() != "192.0.2.20:8000" || mapEntry.GetUntil() != until.UnixMilli() {
		t.Errorf("the map: %v", mapEntry)
	}
	if forward.GetKind() != protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD || forward.GetPort() != 15432 ||
		forward.GetTo() != "db1:5432" || forward.GetBind() != "0.0.0.0" || forward.GetUntil() != until.UnixMilli() {
		t.Errorf("the forward: %v", forward)
	}
	if ports := list.Listed.Ports(); len(ports) != 1 || ports[0].Port != 8000 {
		t.Errorf("the listed set %v", ports)
	}
	// a report with nothing in it lists nothing
	if empty := sidecar.ListenersAppInputsOf(nil); len(empty.Maps) != 0 || len(empty.Forwards) != 0 || len(empty.LocalAddresses) != 0 {
		t.Errorf("no report: %+v", empty)
	}
}

// §26.10's Open: a tls entry, a TCP entry its person labeled http or https, or one on a common web port, judged by port
// and label alone; never a UDP entry, a sock or ssh entry, or a port no label and no web port names.
func TestListenersOpenableByPortAndLabel(t *testing.T) {
	settings := sidecar.DefaultListenersSettings()
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	socket, mapKind := protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP
	label, program := protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_LABEL, protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM
	cases := []struct {
		entry    *protocol.ListenersEntry
		scheme   string
		openable bool
	}{
		{entry: &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, Proto: tcp, Port: 443, Name: "shop"}, scheme: "https", openable: true},
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 9000, Desc: "admin https", DescBy: label}, scheme: "https", openable: true},
		{entry: &protocol.ListenersEntry{Kind: mapKind, Proto: tcp, Port: 9001, Desc: "HTTP panel", DescBy: label}, scheme: "http", openable: true},
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 8080, Desc: "node", DescBy: program}, scheme: "http", openable: true},
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 443, Desc: "nginx", DescBy: program}, scheme: "https", openable: true},
		{entry: &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD, Proto: tcp, Port: 3000, To: "web:3000"}, scheme: "http", openable: true},
		// a program naming itself http is no label
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 9002, Desc: "http", DescBy: program}},
		// a word holding the letters is no label of the scheme
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 9003, Desc: "httpd", DescBy: label}},
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 5432, Desc: "postgres", DescBy: program}},
		{entry: &protocol.ListenersEntry{Kind: socket, Proto: udp, Port: 80, Desc: "http", DescBy: label}},
		{entry: &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK, Proto: tcp, Name: "web"}},
		{entry: &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH, Proto: tcp, Port: 22}},
	}
	for _, testCase := range cases {
		scheme, openable := sidecar.ListenersOpenable(testCase.entry, settings)
		if openable != testCase.openable || scheme != testCase.scheme {
			t.Errorf("%v: %q %t", testCase.entry, scheme, openable)
		}
	}
	// the web ports are the settings'
	narrowed := sidecar.DefaultListenersSettings()
	narrowed.WebPorts = []uint16{9000}
	if _, openable := sidecar.ListenersOpenable(&protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 8080}, narrowed); openable {
		t.Error("a port the settings do not name opened")
	}
	if scheme, openable := sidecar.ListenersOpenable(&protocol.ListenersEntry{Kind: socket, Proto: tcp, Port: 9000}, narrowed); !openable || scheme != "http" {
		t.Errorf("the settings' port: %q %t", scheme, openable)
	}
}

// §26.8's disclosure word from CTRUST's verdict: acknowledged at the current version, grace within a new version's
// grace, required otherwise and where none reads.
func TestListenersAppDisclosureOfVerdicts(t *testing.T) {
	cases := []struct {
		verdict *sidecar.ComputeDisclosureVerdict
		state   string
		version uint32
	}{
		{verdict: nil, state: sidecar.ListenersAppDisclosureRequired},
		{verdict: &sidecar.ComputeDisclosureVerdict{Version: 2, Acknowledged: 2, Covered: true}, state: sidecar.ListenersAppDisclosureAcknowledged, version: 2},
		{verdict: &sidecar.ComputeDisclosureVerdict{Version: 3, Acknowledged: 2, Covered: true, InGrace: true}, state: sidecar.ListenersAppDisclosureGrace, version: 3},
		{verdict: &sidecar.ComputeDisclosureVerdict{Version: 3, Acknowledged: 1}, state: sidecar.ListenersAppDisclosureRequired, version: 3},
	}
	for _, testCase := range cases {
		disclosure := sidecar.ListenersAppDisclosureOf(testCase.verdict)
		if disclosure.State != testCase.state || disclosure.Version != testCase.version {
			t.Errorf("%+v: %+v", testCase.verdict, disclosure)
		}
	}
}

// listeners:publish's verdict as a test sets it, beside the acknowledgment the gate reads from it.
type testListenersAppAcks struct {
	stateLock sync.Mutex
	verdict   *sidecar.ComputeDisclosureVerdict
}

func (self *testListenersAppAcks) Publish(ctx context.Context) (*sidecar.ListenersAck, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.verdict == nil {
		return nil, errors.New("no policy")
	}
	return &sidecar.ListenersAck{Network: self.verdict.Scope == sidecar.ComputeDisclosureScopeNetwork, Stands: self.verdict.Covered,
		GraceEnd: self.verdict.GraceEnd}, nil
}

func (self *testListenersAppAcks) PublishVerdict(ctx context.Context) (*sidecar.ComputeDisclosureVerdict, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.verdict == nil {
		return nil, errors.New("no policy")
	}
	verdict := *self.verdict
	return &verdict, nil
}

func (self *testListenersAppAcks) set(verdict *sidecar.ComputeDisclosureVerdict) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.verdict = verdict
}

// The person's listeners:publish at version, acknowledged at acknowledged.
func testListenersAppVerdict(version uint32, acknowledged uint32) *sidecar.ComputeDisclosureVerdict {
	return &sidecar.ComputeDisclosureVerdict{Id: sidecar.ListenersDisclosureId, Version: version, Asks: true,
		Scope: sidecar.ComputeDisclosureScopePerson, Acknowledged: acknowledged, Covered: version <= acknowledged}
}

// A component over acks and store, with no host bound and the view world's network and files where world is given.
func testListenersAppComponent(t *testing.T, acks sidecar.ListenersAcknowledgments, store sidecar.SidecarStore, world *testListenersViewWorld) *sidecar.ListenersComponent {
	t.Helper()
	sidecarId := sidecar.NewId()
	args := &sidecar.ListenersComponentArgs{
		SidecarId:       func() (sidecar.Id, bool) { return sidecarId, true },
		Store:           func() (sidecar.SidecarStore, error) { return store, nil },
		Acknowledgments: acks,
	}
	if world != nil {
		args.SidecarId = func() (sidecar.Id, bool) { return world.phone.SidecarId, true }
		args.Clock = world.clock
		args.ViewNetwork, args.ViewFiles = world.network, world.files
	}
	component, err := sidecar.NewListenersComponent(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	return component
}

// A fresh sealed directory for the listeners.
func testListenersAppStore(t *testing.T) sidecar.SidecarStore {
	t.Helper()
	store, err := sidecartest.NewFakeStore().Root().Directory("listeners", "listeners")
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// §26.6: listeners:publish's request is raised at the section's first open and at the first start, once each a version,
// naming its id and version alone; kept across a restart; again at a new version; never once the person acknowledged,
// nor on a device whose acknowledgment is the network's.
func TestListenersDisclosurePromptAtFirstOpen(t *testing.T) {
	ctx := context.Background()
	acks := &testListenersAppAcks{verdict: testListenersAppVerdict(2, 0)}
	store := testListenersAppStore(t)
	component := testListenersAppComponent(t, acks, store, nil)

	request, err := component.DisclosurePrompt(ctx, sidecar.ListenersPromptOpen)
	if err != nil || request == nil {
		t.Fatalf("the first open: %v, %v", request, err)
	}
	if request.Method != sidecar.HarnessUiDisclosure || request.DisclosureId != sidecar.ListenersDisclosureId || request.DisclosureVersion != 2 || request.Id == "" {
		t.Fatalf("the request: %+v", request)
	}
	// its JSON names the id and version alone, as §7.6's disclosure request does
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 || fields["method"] != "disclosure" || fields["disclosureId"] != sidecar.ListenersDisclosureId || fields["disclosureVersion"] != 2.0 {
		t.Fatalf("the request's JSON: %s", data)
	}
	if again, err := component.DisclosurePrompt(ctx, sidecar.ListenersPromptOpen); err != nil || again != nil {
		t.Fatalf("a second open: %v, %v", again, err)
	}
	// the first start is a moment of its own
	if start, err := component.DisclosurePrompt(ctx, sidecar.ListenersPromptStart); err != nil || start == nil || start.DisclosureVersion != 2 {
		t.Fatalf("the first start: %v, %v", start, err)
	}
	if again, err := component.DisclosurePrompt(ctx, sidecar.ListenersPromptStart); err != nil || again != nil {
		t.Fatalf("a second start: %v, %v", again, err)
	}
	// a restart reads what was raised
	restarted := testListenersAppComponent(t, acks, store, nil)
	if again, err := restarted.DisclosurePrompt(ctx, sidecar.ListenersPromptOpen); err != nil || again != nil {
		t.Fatalf("an open after a restart: %v, %v", again, err)
	}
	// a new version asks again, in its grace too
	grace := testListenersAppVerdict(3, 2)
	grace.Covered, grace.InGrace = true, true
	acks.set(grace)
	if request, err := restarted.DisclosurePrompt(ctx, sidecar.ListenersPromptOpen); err != nil || request == nil || request.DisclosureVersion != 3 {
		t.Fatalf("a new version's open: %v, %v", request, err)
	}
	// acknowledged, the person is asked nothing
	fresh := testListenersAppComponent(t, acks, testListenersAppStore(t), nil)
	acks.set(testListenersAppVerdict(3, 3))
	for _, moment := range []sidecar.ListenersPromptMoment{sidecar.ListenersPromptOpen, sidecar.ListenersPromptStart} {
		if request, err := fresh.DisclosurePrompt(ctx, moment); err != nil || request != nil {
			t.Errorf("%s after the acknowledgment: %v, %v", moment, request, err)
		}
	}
	// no person sits at a tagged device, and no policy reads nothing to ask for
	network := testListenersAppVerdict(3, 0)
	network.Scope = sidecar.ComputeDisclosureScopeNetwork
	acks.set(network)
	if request, err := fresh.DisclosurePrompt(ctx, sidecar.ListenersPromptOpen); err != nil || request != nil {
		t.Errorf("the network's scope: %v, %v", request, err)
	}
	acks.set(nil)
	if request, err := fresh.DisclosurePrompt(ctx, sidecar.ListenersPromptOpen); err != nil || request != nil {
		t.Errorf("no policy: %v, %v", request, err)
	}
	if _, err := fresh.DisclosurePrompt(ctx, "later"); !errors.Is(err, sidecar.ErrListenersAppParams) {
		t.Errorf("an unknown moment: %v", err)
	}
}

// One device of an answer read as JSON, failing where there is none.
func testListenersAppDeviceIn(t *testing.T, answer map[string]any, sidecarId sidecar.Id) map[string]any {
	t.Helper()
	for _, device := range answer["devices"].([]any) {
		if device := device.(map[string]any); device["sidecar"] == sidecarId.String() {
			return device
		}
	}
	t.Fatalf("no device %s in %v", sidecarId, answer)
	return nil
}

// An answer as the JSON an app reads.
func testListenersAppJson(t *testing.T, answer *sidecar.ListenersAppList) map[string]any {
	t.Helper()
	data, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]any{}
	if err := json.Unmarshal(data, &read); err != nil {
		t.Fatal(err)
	}
	return read
}

// §26.8's List answer over a view: its version, disclosure and lists; each device's sidecar, names, address, whose,
// online, updated, withheld (null where it publishes) and badge, in the view's order; each entry's address, private
// name, description and its source, badge and rule, and the openable mark with its url; own-view and hidden entries only
// where include_own_view asks; an offline device, one with no address and one this device cannot send to.
func TestListenersAppListAnswersTheSectionsShape(t *testing.T) {
	world := newTestListenersViewWorld(t)
	start := world.clock.Now()
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, world.file(world.laptop, start, 0, testListenersViewSocket(5432, "postgres")))
	world.files.write(world.desktop.SidecarId, world.desktop.SidecarId, world.file(world.desktop, start.Add(-10*time.Minute), 0, testListenersViewSocket(8080, "node")))
	world.files.write(world.server.SidecarId, world.server.SidecarId, world.file(world.server, start, protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK))
	world.own = &sidecar.ListenersOwnList{
		File: &protocol.ListenersFile{Entries: []*protocol.ListenersEntry{testListenersViewSocket(3000, "vite")}},
		Own: []*protocol.ListenersEntry{
			{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 9222,
				Bind: "127.0.0.1", Desc: "chrome", OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK},
			{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 5000,
				Bind: "0.0.0.0", Desc: "flask", OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN},
		},
	}
	// the desktop's rules compiled here, its entries reachable by the listeners rule
	world.desktop.State = &bridge.BridgeState{}
	world.reach = func(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachListenersRule}
	}
	disclosure := &sidecar.ListenersAppDisclosure{State: sidecar.ListenersAppDisclosureAcknowledged, Version: 2}
	answer := testListenersAppJson(t, sidecar.ListenersAppListOf(world.list(), disclosure, &sidecar.ListenersAppListOptions{}, true, world.settings))
	if answer["v"] != 1.0 || answer["disclosure"] != "acknowledged" || answer["disclosure_version"] != 2.0 || answer["lists"] != "all" {
		t.Fatalf("the answer: %v", answer)
	}
	whose := []any{}
	for _, device := range answer["devices"].([]any) {
		whose = append(whose, device.(map[string]any)["whose"])
	}
	if !slices.Equal(whose, []any{"this_device", "own", "member", "member", "tagged"}) {
		t.Fatalf("the order %v", whose)
	}

	phone := testListenersAppDeviceIn(t, answer, world.phone.SidecarId)
	if withheld, present := phone["withheld"]; !present || withheld != nil || phone["name"] != "phone" || phone["online"] != true ||
		phone["address"] != "100.64.0.2" || phone["badge"] != "" {
		t.Fatalf("this device: %v", phone)
	}
	phoneEntries := phone["entries"].([]any)
	if len(phoneEntries) != 1 {
		t.Fatalf("this device's entries without its own view: %v", phoneEntries)
	}
	if entry := phoneEntries[0].(map[string]any); entry["port"] != 3000.0 || entry["badge"] != "listed" || entry["openable"] != true ||
		entry["open_url"] != "http://100.64.0.2:3000" || entry["address"] != "100.64.0.2:3000" || entry["private_name"] != "phone.net.ur.example:3000" {
		t.Fatalf("this device's entry: %v", entry)
	}

	laptop := testListenersAppDeviceIn(t, answer, world.laptop.SidecarId)
	laptopEntry := laptop["entries"].([]any)[0].(map[string]any)
	if laptop["online"] != true || laptop["updated"] != start.UTC().Format("2006-01-02T15:04Z") || laptop["private_name"] != "laptop.net.ur.example" ||
		laptopEntry["address"] != "100.64.0.3:5432" || laptopEntry["desc"] != "postgres" || laptopEntry["desc_by"] != "program" ||
		laptopEntry["kind"] != "socket" || laptopEntry["proto"] != "tcp" || laptopEntry["badge"] != "blocked" {
		t.Fatalf("the person's laptop, its rules not compiled here: %v", laptop)
	}
	if _, ruled := laptopEntry["rule"]; ruled || laptopEntry["openable"] != nil {
		t.Fatalf("an unevaluated entry names a rule, or a database opens: %v", laptopEntry)
	}
	desktopEntry := testListenersAppDeviceIn(t, answer, world.desktop.SidecarId)["entries"].([]any)[0].(map[string]any)
	if desktopEntry["badge"] != "reachable" || desktopEntry["rule"] != "listeners rule" || desktopEntry["open_url"] != "http://100.64.0.4:8080" {
		t.Fatalf("another member's web server: %v", desktopEntry)
	}
	nowhere := testListenersAppDeviceIn(t, answer, world.nowhere.SidecarId)
	if nowhere["badge"] != "waiting" || nowhere["online"] != false || nowhere["updated"] != "" || nowhere["withheld"] != nil || len(nowhere["entries"].([]any)) != 0 {
		t.Fatalf("a device with no list: %v", nowhere)
	}
	server := testListenersAppDeviceIn(t, answer, world.server.SidecarId)
	if server["withheld"] != "network_ack" || server["badge"] != "waiting" || server["waiting"] != "network_ack" || len(server["entries"].([]any)) != 0 {
		t.Fatalf("a tagged server waiting for the network's acknowledgment: %v", server)
	}

	// the own view and the hidden entries, where asked
	withOwn := testListenersAppJson(t, sidecar.ListenersAppListOf(world.list(), disclosure, &sidecar.ListenersAppListOptions{IncludeOwnView: true}, true, world.settings))
	ownEntries := testListenersAppDeviceIn(t, withOwn, world.phone.SidecarId)["entries"].([]any)
	if len(ownEntries) != 3 {
		t.Fatalf("this device's entries with its own view: %v", ownEntries)
	}
	chrome, flask := ownEntries[1].(map[string]any), ownEntries[2].(map[string]any)
	if chrome["badge"] != "this_device_only" || chrome["map_it"] != true || chrome["address"] != "127.0.0.1:9222" || chrome["hidden"] != nil {
		t.Errorf("a loopback socket: %v", chrome)
	}
	if flask["badge"] != "hidden" || flask["hidden"] != true {
		t.Errorf("a hidden entry: %v", flask)
	}

	// a list with no address, and every list from a device that cannot send into the overlay
	world.files.write(world.nowhere.SidecarId, world.nowhere.SidecarId, world.file(world.nowhere, start, 0, testListenersViewSocket(22, "sshd")))
	cut := testListenersAppJson(t, sidecar.ListenersAppListOf(world.list(), disclosure, &sidecar.ListenersAppListOptions{}, false, world.settings))
	if badge := testListenersAppDeviceIn(t, cut, world.nowhere.SidecarId)["badge"]; badge != "no_address" {
		t.Errorf("a device with no address: %v", badge)
	}
	if badge := testListenersAppDeviceIn(t, cut, world.laptop.SidecarId)["badge"]; badge != "not_from_here" {
		t.Errorf("a device this one cannot send to: %v", badge)
	}
	// an old list, which no live answer freshens, is offline
	world.clock.Advance(world.settings.OfflineAge + time.Minute)
	offline := testListenersAppDeviceIn(t, testListenersAppJson(t, sidecar.ListenersAppListOf(world.list(), disclosure, nil, true, world.settings)), world.desktop.SidecarId)
	if offline["badge"] != "offline" || offline["online"] != false {
		t.Errorf("an old list: %v", offline)
	}
}

// AppList over a component: the viewer's view with the person's listeners:publish as CTRUST's verdict gives it, and
// required where none reads.
func TestListenersAppListOverAComponent(t *testing.T) {
	world := newTestListenersViewWorld(t)
	acks := &testListenersAppAcks{verdict: testListenersAppVerdict(3, 2)}
	component := testListenersAppComponent(t, acks, testListenersAppStore(t), world)
	answer, err := component.AppList(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Disclosure != sidecar.ListenersAppDisclosureRequired || answer.DisclosureVersion != 3 || len(answer.Devices) != 5 ||
		answer.Devices[0].Whose != "this_device" {
		t.Fatalf("the answer: %+v", answer)
	}
	acks.set(nil)
	if answer, err := component.AppList(context.Background(), nil); err != nil || answer.Disclosure != sidecar.ListenersAppDisclosureRequired || answer.DisclosureVersion != 0 {
		t.Fatalf("with no policy: %+v, %v", answer, err)
	}
	// a component with nothing to view answers why
	bare := testListenersAppComponent(t, acks, testListenersAppStore(t), nil)
	if _, err := bare.AppList(context.Background(), nil); !errors.Is(err, sidecar.ErrComputeComponentUnavailable) {
		t.Errorf("no viewer: %v", err)
	}
}

// An app's or a remote call's port: 1 to 65535, tcp, udp or the empty protocol, tcp's; and its text.
func TestListenersAppPort(t *testing.T) {
	if proto, port, err := sidecar.ListenersAppPort(8080, ""); err != nil || proto != protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP || port != 8080 {
		t.Errorf("tcp's default: %v %d %v", proto, port, err)
	}
	if proto, port, err := sidecar.ListenersAppPort(51820, "udp"); err != nil || proto != protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP || port != 51820 ||
		sidecar.ListenersPortText(proto, port) != "51820/udp" {
		t.Errorf("udp: %v %d %v", proto, port, err)
	}
	for _, refused := range []struct {
		port  int64
		proto string
	}{{0, "tcp"}, {65536, "tcp"}, {-1, ""}, {80, "sctp"}, {80, "TCP"}} {
		if _, _, err := sidecar.ListenersAppPort(refused.port, refused.proto); !errors.Is(err, sidecar.ErrListenersAppParams) {
			t.Errorf("%d/%s: %v", refused.port, refused.proto, err)
		}
	}
}
