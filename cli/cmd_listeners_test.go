// ur listeners (LSTN-M13-13; DESIGN-COMPUTE §26.6, §26.10): its forms parse as §26.10 writes them, its listing prints
// `ip:port (description)` with each device's group, private name, kind, age and this device's badge; on a fake daemon
// the first run shows listeners:publish, then this device's own list to confirm, each on /dev/tty and sent confirmed;
// label and unhide go only confirmed, a hide at once; --all asks live; ur status names the wait; and the wiring adapts
// the device role's listed set and reach.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
)

func TestUrListenersCommandsParse(t *testing.T) {
	parse := func(args ...string) docopt.Opts {
		t.Helper()
		parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
		options, err := parser.ParseArgs("Usage:\n"+urCommands["listeners"].usage+"\n", args, "")
		if err != nil {
			t.Fatalf("%v does not parse: %v", args, err)
		}
		return options
	}
	if options := parse("listeners", "--json", "--all", "--device=laptop", "--network=acme"); options["--json"] != true || options["--all"] != true ||
		options["--device"] != "laptop" || options["--network"] != "acme" {
		t.Errorf("the listing: %v", options)
	}
	if options := parse("listeners", "label", "51820/udp", "wireguard"); options["label"] != true || options["<port>"] != "51820/udp" || options["<text>"] != "wireguard" {
		t.Errorf("label: %v", options)
	}
	if options := parse("listeners", "label", "3000", "shop", "--type=_http._tcp"); options["--type"] != "_http._tcp" {
		t.Errorf("label --type: %v", options)
	}
	if options := parse("listeners", "label", "3000", "--clear"); options["--clear"] != true {
		t.Errorf("label --clear: %v", options)
	}
	for _, verb := range []string{"hide", "unhide"} {
		for _, port := range []string{"5432", "51820/udp", "device"} {
			if options := parse("listeners", verb, port); options[verb] != true || options["<port>"] != port {
				t.Errorf("%s %s: %v", verb, port, options)
			}
		}
	}
	if options := parse("listeners", "refresh"); options["refresh"] != true || options["<device>"] != nil {
		t.Errorf("refresh: %v", options)
	}
	if options := parse("listeners", "refresh", "desktop"); options["<device>"] != "desktop" {
		t.Errorf("refresh desktop: %v", options)
	}
}

// A listing with each kind of line.
func testUrListenersReply() *sidecar.DaemonListenersListReply {
	memberId := sidecar.NewId()
	return &sidecar.DaemonListenersListReply{RepoStands: true, Devices: []*sidecar.DaemonListenersDevice{{
		SidecarId: sidecar.NewId(), ClientName: "laptop", PrivateName: "laptop.net.ur.example", Group: "this_device", MemberId: &memberId,
		Address: "100.64.0.3", Listed: true, Withheld: "device",
		Entries: []*sidecar.DaemonListenersEntry{
			{Kind: "socket", Protocol: "tcp", Port: 5432, Endpoint: "100.64.0.3:5432", Named: "laptop.net.ur.example:5432",
				ListingDeviceDescription: "postgres", DescriptionBy: "program", Badge: &sidecar.DaemonListenersBadge{Kind: "listed"}},
			{Kind: "socket", Protocol: "tcp", Port: 6379, Endpoint: "127.0.0.1:6379", ListingDeviceDescription: "redis-server",
				OwnView: "loopback", Badge: &sidecar.DaemonListenersBadge{Kind: "this_device_only", MapIt: true}},
		},
	}, {
		SidecarId: sidecar.NewId(), ClientName: "desktop", PrivateName: "desktop.net.ur.example", Group: "member", Address: "100.64.0.4",
		Listed: true, AgeMs: 3 * 60 * 1000,
		Entries: []*sidecar.DaemonListenersEntry{
			{Kind: "socket", Protocol: "tcp", Port: 8080, Endpoint: "100.64.0.4:8080", Named: "desktop.net.ur.example:8080",
				ListingDeviceDescription: "node\x1b[31m", Badge: &sidecar.DaemonListenersBadge{Kind: "reachable", Admits: "listeners_rule"}},
			{Kind: "map", Protocol: "tcp", Port: 8000, Endpoint: "100.64.0.4:8000", ListingDeviceDescription: "nas admin", Target: "192.0.2.20:8000",
				Badge: &sidecar.DaemonListenersBadge{Kind: "blocked", Fix: "narrowed", Ask: true}},
			{Kind: "forward", Protocol: "tcp", Port: 15432, Endpoint: "100.64.0.4:15432", To: "db1:5432",
				Badge: &sidecar.DaemonListenersBadge{Kind: "not_from_here"}},
		},
	}, {
		SidecarId: sidecar.NewId(), ClientName: "server", Group: "tagged", Listed: true, AgeMs: 2 * 3600 * 1000, Withheld: "network_ack",
		Badge: &sidecar.DaemonListenersBadge{Kind: "waiting", Waiting: "network_ack"}, Entries: []*sidecar.DaemonListenersEntry{},
	}}}
}

// The listing for a person: each device's group, private name, address and age, and each entry's `ip:port
// (description)`, its private name, kind and badge, a description's control characters made printable.
func TestUrListenersPrints(t *testing.T) {
	stdout := &bytes.Buffer{}
	printUrListeners(&urCli{stdout: stdout}, testUrListenersReply())
	text := stdout.String()
	for _, want := range []string{
		"laptop  this device  laptop.net.ur.example  100.64.0.3  list now  withheld device",
		"  100.64.0.3:5432 (postgres)  laptop.net.ur.example:5432  socket/tcp  listed",
		"  127.0.0.1:6379 (redis-server)  socket/tcp  this device only",
		"desktop  member  desktop.net.ur.example  100.64.0.4  list 3m old",
		"socket/tcp  reachable (listeners rule)",
		"  100.64.0.4:8000 (nas admin, → 192.0.2.20:8000)  map/tcp  blocked (an admin's rule leaves this device out), ask with ur approve",
		"  100.64.0.4:15432 (→ db1:5432)  forward/tcp  not from here",
		"server  tagged  no address  list 2h old  waiting (no Owner or Admin has acknowledged listeners:publish for the network)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the listing lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Errorf("a description's control character reached the terminal:\n%q", text)
	}
}

// A fake daemon's listeners methods, recording each call's method, params and confirmation.
type testUrListenersDaemon struct {
	t      *testing.T
	status *sidecar.DaemonListenersStatusReply
	list   *sidecar.DaemonListenersListReply
	// the disclosure's view, nil for none asked
	disclosure *sidecar.ComputeDisclosureView

	stateLock sync.Mutex
	calls     []testUrListenersCall
}

// One call the fake daemon took.
type testUrListenersCall struct {
	method    string
	params    string
	confirmed bool
}

// The methods, registered on a daemon of no network: each answers what the fake holds.
func (self *testUrListenersDaemon) methods() []*sidecar.DaemonMethod {
	answer := func(name string, confirm bool, reply func() any) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			self.calls = append(self.calls, testUrListenersCall{method: name, params: string(call.Params), confirmed: call.Confirmed})
			self.stateLock.Unlock()
			return reply(), nil
		}}
	}
	status := func() any { return self.status }
	return []*sidecar.DaemonMethod{
		answer(sidecar.DaemonMethodListenersStatus, false, status),
		answer(sidecar.DaemonMethodListenersList, false, func() any { return self.list }),
		answer(sidecar.DaemonMethodListenersRefresh, false, func() any { return &sidecar.DaemonListenersListReply{UnansweredCount: 1} }),
		answer(sidecar.DaemonMethodListenersHide, false, status),
		answer(sidecar.DaemonMethodListenersHideDevice, false, status),
		answer(sidecar.DaemonMethodListenersLabel, true, status),
		answer(sidecar.DaemonMethodListenersUnhide, true, status),
		answer(sidecar.DaemonMethodListenersConfirm, true, status),
		answer(sidecar.DaemonMethodComputeDisclosureList, false, func() any {
			list := &sidecar.ComputeDisclosureList{}
			if self.disclosure != nil {
				list.Disclosures = []*sidecar.ComputeDisclosureView{self.disclosure}
			}
			return list
		}),
		answer(sidecar.DaemonMethodComputeDisclosureOpen, true, func() any { return &sidecar.DaemonComputeDisclosureActReply{} }),
		answer(sidecar.DaemonMethodComputeDisclosureAck, true, func() any { return &sidecar.DaemonComputeDisclosureActReply{} }),
	}
}

// The calls taken so far, by method.
func (self *testUrListenersDaemon) taken() []testUrListenersCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// The calls of one method.
func (self *testUrListenersDaemon) callsOf(method string) []testUrListenersCall {
	calls := []testUrListenersCall{}
	for _, call := range self.taken() {
		if call.method == method {
			calls = append(calls, call)
		}
	}
	return calls
}

// A ur on a daemon serving the fake.
func newTestUrListenersCli(t *testing.T, fake *testUrListenersDaemon) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range fake.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return newTestUrCli(daemon.socketPath)
}

// §26.6's first run: before the acknowledgment, listeners:publish shows on /dev/tty and "I understand" there
// acknowledges it, sent confirmed; then this desktop's own list shows there and a yes confirms it, sent confirmed;
// then the listing prints.
func TestUrListenersFirstRunShowsTheDisclosureThenTheOwnList(t *testing.T) {
	fake := &testUrListenersDaemon{
		t:      t,
		status: &sidecar.DaemonListenersStatusReply{Bound: true, Withheld: "disclosure", ListsSockets: true},
		list:   testUrListenersReply(),
		disclosure: &sidecar.ComputeDisclosureView{Id: urListenersDisclosureId, Version: 1, Asks: true, Scope: sidecar.ComputeDisclosureScopePerson,
			Summary: "Every device of your network sees the services your devices listen on."},
	}
	cli, stdout, _ := newTestUrListenersCli(t, fake)
	tty := &testTty{lines: []string{sidecar.HarnessDisclosureAcknowledgment, "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "listeners"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	written := tty.written.String()
	disclosureAt := strings.Index(written, "Every device of your network sees")
	ownListAt := strings.Index(written, "100.64.0.3:5432 (postgres)")
	if disclosureAt < 0 || ownListAt < 0 || ownListAt < disclosureAt || strings.Contains(written, "100.64.0.4:8080") {
		t.Fatalf("the terminal showed:\n%s", written)
	}
	acks := fake.callsOf(sidecar.DaemonMethodComputeDisclosureAck)
	confirms := fake.callsOf(sidecar.DaemonMethodListenersConfirm)
	if len(acks) != 1 || !acks[0].confirmed || !strings.Contains(acks[0].params, urListenersDisclosureId) || len(confirms) != 1 || !confirms[0].confirmed {
		t.Fatalf("acknowledged %+v, confirmed %+v", acks, confirms)
	}
	if !strings.Contains(stdout.String(), "desktop  member") {
		t.Errorf("no listing after the first run:\n%s", stdout.String())
	}
}

// A no at the own list's question confirms nothing and still lists; a device already confirmed is asked nothing; and
// without a terminal nothing is acknowledged or confirmed, the listing printing what it can.
func TestUrListenersFirstRunConfirmsOnlyThePersonsYes(t *testing.T) {
	fake := &testUrListenersDaemon{t: t, status: &sidecar.DaemonListenersStatusReply{Bound: true, Withheld: "device", ListsSockets: true},
		list: testUrListenersReply()}
	cli, stdout, _ := newTestUrListenersCli(t, fake)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "listeners"}); code != urExitOk || len(fake.callsOf(sidecar.DaemonMethodListenersConfirm)) != 0 {
		t.Fatalf("a no: exit %d, confirms %+v", code, fake.callsOf(sidecar.DaemonMethodListenersConfirm))
	}
	if !strings.Contains(stdout.String(), "desktop  member") {
		t.Errorf("no listing after a no:\n%s", stdout.String())
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if code := cli.main(context.Background(), []string{"ur", "listeners"}); code != urExitOk || len(fake.callsOf(sidecar.DaemonMethodListenersConfirm)) != 0 {
		t.Fatalf("no terminal: exit %d", code)
	}
	fake.status = &sidecar.DaemonListenersStatusReply{Bound: true, ListsSockets: true, Confirmed: true}
	asked := false
	cli.openTty = func() (urTty, error) { asked = true; return &testTty{}, nil }
	if code := cli.main(context.Background(), []string{"ur", "listeners"}); code != urExitOk || asked {
		t.Fatalf("a confirmed device: exit %d, asked %t", code, asked)
	}
}

// label and unhide reach the daemon only confirmed on /dev/tty, a no sending nothing; a hide goes at once, unconfirmed;
// the whole device by its word; --all asks live; refresh names the unanswered; --json marks the description.
func TestUrListenersActsAndOptions(t *testing.T) {
	fake := &testUrListenersDaemon{t: t, status: &sidecar.DaemonListenersStatusReply{Bound: true, Confirmed: true}, list: testUrListenersReply()}
	cli, stdout, _ := newTestUrListenersCli(t, fake)
	answer := func(line string) {
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{line}}, nil }
	}
	answer("n")
	if code := cli.main(context.Background(), []string{"ur", "listeners", "label", "3000", "shop"}); code == urExitOk {
		t.Error("a label not confirmed went")
	}
	if code := cli.main(context.Background(), []string{"ur", "listeners", "unhide", "3000"}); code == urExitOk {
		t.Error("an unhide not confirmed went")
	}
	if calls := append(fake.callsOf(sidecar.DaemonMethodListenersLabel), fake.callsOf(sidecar.DaemonMethodListenersUnhide)...); len(calls) != 0 {
		t.Fatalf("sent %+v", calls)
	}
	answer("y")
	for _, args := range [][]string{{"label", "51820/udp", "wireguard"}, {"label", "3000", "--clear"}, {"unhide", "3000"}, {"unhide", "device"}} {
		if code := cli.main(context.Background(), append([]string{"ur", "listeners"}, args...)); code != urExitOk {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	labels := fake.callsOf(sidecar.DaemonMethodListenersLabel)
	if len(labels) != 2 || !labels[0].confirmed || !strings.Contains(labels[0].params, `"port":"51820/udp"`) || !strings.Contains(labels[1].params, `"clear":true`) {
		t.Errorf("labels %+v", labels)
	}
	if unhides := fake.callsOf(sidecar.DaemonMethodListenersUnhide); len(unhides) != 1 || !unhides[0].confirmed {
		t.Errorf("unhides %+v", unhides)
	}
	if devices := fake.callsOf(sidecar.DaemonMethodListenersHideDevice); len(devices) != 1 || !devices[0].confirmed || !strings.Contains(devices[0].params, `"hidden":false`) {
		t.Errorf("the device's unhide %+v", devices)
	}
	// a hide needs no confirmation, the device's hide by its word
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	for _, args := range [][]string{{"hide", "5432"}, {"hide", "device"}} {
		if code := cli.main(context.Background(), append([]string{"ur", "listeners"}, args...)); code != urExitOk {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if hides := fake.callsOf(sidecar.DaemonMethodListenersHide); len(hides) != 1 || hides[0].confirmed {
		t.Errorf("hides %+v", hides)
	}
	if code := cli.main(context.Background(), []string{"ur", "listeners", "hide", "nothing"}); code == urExitOk {
		t.Error("a hide of no port went")
	}
	// --all asks live
	if code := cli.main(context.Background(), []string{"ur", "listeners", "--all"}); code != urExitOk {
		t.Fatalf("--all: exit %d", code)
	}
	lists := fake.callsOf(sidecar.DaemonMethodListenersList)
	if len(lists) == 0 || !strings.Contains(lists[len(lists)-1].params, `"all":true`) {
		t.Errorf("--all did not ask live: %+v", lists)
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "listeners", "refresh"}); code != urExitOk || !strings.Contains(stdout.String(), "1 of its person's other devices did not answer") {
		t.Errorf("refresh: exit %d\n%s", code, stdout.String())
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "listeners", "--json"}); code != urExitOk {
		t.Fatalf("--json: exit %d", code)
	}
	reply := &sidecar.DaemonListenersListReply{}
	if err := json.Unmarshal(stdout.Bytes(), reply); err != nil || !strings.Contains(stdout.String(), `"listing_device_description": "postgres"`) {
		t.Errorf("--json: %v\n%s", err, stdout.String())
	}
}

// ur status's section names what each network's listeners wait for and its fix, or that they publish.
func TestUrListenersStatusSection(t *testing.T) {
	networkId := sidecar.NewId()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodStatusListeners, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &urStatusListenersReply{Networks: []*urStatusListenersNetwork{
				{NetworkId: networkId, Status: sidecar.DaemonListenersStatusOf(&sidecar.ListenersPublishStatus{Bound: true,
					Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE})},
				{NetworkId: networkId, Status: sidecar.DaemonListenersStatusOf(&sidecar.ListenersPublishStatus{Bound: true, ListedCount: 3})},
			}}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	printUrStatusListeners(context.Background(), cli)
	text := stdout.String()
	for _, want := range []string{
		"listeners:  network " + networkId.String() + ": waits for its person's acknowledgment of listeners:publish (ur listeners, or ur disclosures ack listeners:publish",
		"listeners:  network " + networkId.String() + ": publishes, 3 listed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("ur status lacks %q:\n%s", want, text)
		}
	}
}

// A bridge's listed set as a test sees it.
type testUrListenersBridge struct {
	stateLock  sync.Mutex
	set        []device.BridgeListedPort
	generation uint64
	removed    []device.BridgeListedPort
	callbacks  int
	addresses  int
}

func (self *testUrListenersBridge) SetListedPorts(ports []device.BridgeListedPort, generation uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.set, self.generation = slices.Clone(ports), generation
	return nil
}

func (self *testUrListenersBridge) RemoveListedPorts(ports []device.BridgeListedPort) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removed = append(self.removed, ports...)
	return nil
}

func (self *testUrListenersBridge) AddChangeCallback(callback func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callbacks += 1
	return func() {}
}

func (self *testUrListenersBridge) Status() device.BridgeStatus {
	return device.BridgeStatus{}
}

// The wiring's adapters: the hook's listed set reaches the bridge as IP protocol numbers under its generation, and a
// removal as the ports taken out; the badges' reach is device's own evaluation, which reads blocked with no state.
func TestUrListenersWiringAdaptsTheBridge(t *testing.T) {
	bridge := &testUrListenersBridge{}
	sink := &urListenersSink{bridge: bridge}
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	set := &sidecar.ListenersListedSet{Entries: []*sidecar.ListenersListedEntry{
		{ListenersListedPort: sidecar.ListenersListedPort{Protocol: tcp, Port: 5432}},
		{ListenersListedPort: sidecar.ListenersListedPort{Protocol: udp, Port: 51820}},
	}}
	if err := sink.SetListed(set, 7); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(bridge.set, []device.BridgeListedPort{{Protocol: 6, Port: 5432}, {Protocol: 17, Port: 51820}}) || bridge.generation != 7 {
		t.Errorf("the bridge took %v under %d", bridge.set, bridge.generation)
	}
	if err := sink.Remove([]sidecar.ListenersListedPort{{Protocol: udp, Port: 51820}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(bridge.removed, []device.BridgeListedPort{{Protocol: 17, Port: 51820}}) {
		t.Errorf("removed %v", bridge.removed)
	}
	reach := urListenersReach(&sidecar.ListenersReachQuery{Listed: set, Viewer: sidecar.NewId(), Protocol: tcp, Port: 5432})
	if reach.Verdict != sidecar.ListenersReachBlocked {
		t.Errorf("no state reads %v", reach.Verdict)
	}
	// a claim is wired only where ur tun ip auto may claim, beside the network's discovery
	args := &urBridgeBuildArgs{}
	wire := &urBridgeWire{args: &urBridgeWireArgs{NetworkId: sidecar.NewId()}}
	network := &urBridgeNetwork{componentSettings: sidecar.DefaultBridgeComponentSettings(), config: &urBridgeConfig{Filer: &sidecar.BridgeFiler{}}}
	if built := args.listenersArgs(wire, network, nil); built.Claimer != nil || built.Discovery != nil || built.Forwards != nil {
		t.Errorf("the default settings wire %+v", built)
	}
	network.componentSettings.AutoAddressEnabled = true
	if built := args.listenersArgs(wire, network, nil); built.Claimer == nil {
		t.Error("no claim where ur tun ip auto may claim")
	}
}
