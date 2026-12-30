// ur listeners (LSTN-M13-13; DESIGN-COMPUTE §26.6, §26.10, D-LSTN-14): its forms parse as §26.10 writes them, its
// listing prints List's answer, `ip:port (description)` with each device's group, private name, kind, age and this
// device's badge; on a fake daemon the first run shows listeners:publish, then this device's own list to confirm, each on
// /dev/tty and sent confirmed; label and unhide go only confirmed, a hide at once; --all asks live first; --json prints
// the answer itself and --device one device; ur status names the wait; and the wiring adapts the device role's listed
// set and reach.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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

// List's answer as the daemon's listeners.view gives it (§26.8), with each kind of line, its lists' times by now.
func testUrListenersList(now time.Time) *sidecar.ListenersAppList {
	minute := func(at time.Time) string {
		return at.UTC().Truncate(time.Minute).Format("2006-01-02T15:04Z")
	}
	word := func(text string) *string {
		return &text
	}
	reachable := sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeReachable)
	blocked := sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeBlocked)
	return &sidecar.ListenersAppList{V: sidecar.ListenersAppListVersion, Disclosure: sidecar.ListenersAppDisclosureAcknowledged,
		DisclosureVersion: 1, Lists: sidecar.ListenersAppListsAll, Devices: []*sidecar.ListenersAppDevice{{
			Sidecar: sidecar.NewId().String(), Name: "laptop", PrivateName: "laptop.net.ur.example", Address: "100.64.0.3",
			Whose: "this_device", Online: true, Updated: minute(now), Withheld: word("device"),
			Entries: []*sidecar.ListenersAppEntry{
				{Kind: "socket", Proto: "tcp", Port: 5432, Address: "100.64.0.3:5432", PrivateName: "laptop.net.ur.example:5432",
					Desc: "postgres", DescBy: "program", Badge: sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeListed)},
				{Kind: "socket", Proto: "tcp", Port: 6379, Address: "127.0.0.1:6379", Desc: "redis-server", DescBy: "program",
					Badge: sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeThisDeviceOnly), MapIt: true},
			},
		}, {
			Sidecar: sidecar.NewId().String(), Name: "desktop", PrivateName: "desktop.net.ur.example", Address: "100.64.0.4",
			Whose: "member", Online: true, Updated: minute(now.Add(-3 * time.Minute)),
			Entries: []*sidecar.ListenersAppEntry{
				{Kind: "socket", Proto: "tcp", Port: 8080, Address: "100.64.0.4:8080", PrivateName: "desktop.net.ur.example:8080",
					Desc: "node\x1b[31m", DescBy: "program", Badge: reachable, Rule: "listeners rule", Openable: true, OpenUrl: "http://100.64.0.4:8080"},
				{Kind: "map", Proto: "tcp", Port: 8000, Address: "100.64.0.4:8000", Desc: "nas admin", DescBy: "label", Target: "192.0.2.20:8000",
					Badge: blocked, Rule: sidecar.ListenersAppFixWord(sidecar.ListenersFixNarrowed), Ask: true},
				{Kind: "forward", Proto: "tcp", Port: 15432, Address: "100.64.0.4:15432", To: "db1:5432",
					Badge: sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeNotFromHere)},
			},
		}, {
			Sidecar: sidecar.NewId().String(), Name: "server", Whose: "tagged", Online: true, Updated: minute(now.Add(-2 * time.Hour)),
			Withheld: word("network_ack"), Badge: sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeWaiting), Waiting: "network_ack",
			Entries: []*sidecar.ListenersAppEntry{},
		}}}
}

// The listing for a person, from List's answer (D-LSTN-14): each device's group, private name, address and age, and each
// entry's `ip:port (description)`, its private name, kind and badge, a description's control characters made
// printable; what listeners:publish waits for, and the devices a live ask did not reach.
func TestUrListenersPrints(t *testing.T) {
	stdout := &bytes.Buffer{}
	now := time.Now()
	printUrListeners(&urCli{stdout: stdout}, testUrListenersList(now), 0, now)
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
	if strings.Contains(text, "listeners:publish is not") || strings.Contains(text, "listeners:publish has") || strings.Contains(text, "did not answer") {
		t.Errorf("an acknowledged list that every device answered says otherwise:\n%s", text)
	}
	waiting := testUrListenersList(now)
	waiting.Disclosure = sidecar.ListenersAppDisclosureRequired
	stdout.Reset()
	printUrListeners(&urCli{stdout: stdout}, waiting, 2, now)
	for _, want := range []string{
		"listeners:publish is not acknowledged: this device publishes nothing until it is",
		"2 of this person's other devices did not answer a live ask",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the listing lacks %q:\n%s", want, stdout.String())
		}
	}
}

// A fake daemon's listeners methods, recording each call's method, params and confirmation.
type testUrListenersDaemon struct {
	t      *testing.T
	status *sidecar.DaemonListenersStatusReply
	list   *sidecar.ListenersAppList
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
		answer(sidecar.DaemonMethodListenersView, false, func() any { return self.list }),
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
		disclosure: &sidecar.ComputeDisclosureView{Id: urListenersDisclosureId, Version: 1, Asks: true, Scope: sidecar.ComputeDisclosureScopePerson,
			Summary: "Every device of your network sees the services your devices listen on."},
		list: testUrListenersList(time.Now()),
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
		list: testUrListenersList(time.Now())}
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
// the whole device by its word; --all asks live first, then reads the answer with the own view; refresh names the
// unanswered; --json prints List's answer, each description beside its source; --device one device by its name or id.
func TestUrListenersActsAndOptions(t *testing.T) {
	fake := &testUrListenersDaemon{t: t, status: &sidecar.DaemonListenersStatusReply{Bound: true, Confirmed: true}, list: testUrListenersList(time.Now())}
	cli, stdout, stderr := newTestUrListenersCli(t, fake)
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
	for _, args := range [][]string{{"hide", "nothing"}, {"label", "nothing", "shop"}} {
		if code := cli.main(context.Background(), append([]string{"ur", "listeners"}, args...)); code != urExitUsage {
			t.Errorf("%v names no port: exit %d", args, code)
		}
	}
	// --all asks live, then reads the answer with the own view
	before := len(fake.taken())
	if code := cli.main(context.Background(), []string{"ur", "listeners", "--all"}); code != urExitOk {
		t.Fatalf("--all: exit %d", code)
	}
	methods := []string{}
	views := []testUrListenersCall{}
	for _, call := range fake.taken()[before:] {
		methods = append(methods, call.method)
		if call.method == sidecar.DaemonMethodListenersView {
			views = append(views, call)
		}
	}
	refreshAt, viewAt := slices.Index(methods, sidecar.DaemonMethodListenersRefresh), slices.Index(methods, sidecar.DaemonMethodListenersView)
	if refreshAt < 0 || viewAt < refreshAt || len(views) != 1 || !strings.Contains(views[0].params, `"include_own_view":true`) {
		t.Errorf("--all called %v, the views %+v", methods, views)
	}
	if lists := fake.callsOf(sidecar.DaemonMethodListenersList); len(lists) != 0 {
		t.Errorf("ur listeners read listeners.list: %+v", lists)
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "listeners", "refresh"}); code != urExitOk || !strings.Contains(stdout.String(), "1 of its person's other devices did not answer") {
		t.Errorf("refresh: exit %d\n%s", code, stdout.String())
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "listeners", "--json"}); code != urExitOk {
		t.Fatalf("--json: exit %d", code)
	}
	list := &sidecar.ListenersAppList{}
	if err := json.Unmarshal(stdout.Bytes(), list); err != nil || list.V != sidecar.ListenersAppListVersion || len(list.Devices) != 3 ||
		!strings.Contains(stdout.String(), `"desc": "postgres"`) || !strings.Contains(stdout.String(), `"desc_by": "program"`) {
		t.Errorf("--json: %v\n%s", err, stdout.String())
	}
	// one device, by its client name, by its private name case aside, or by its id
	for _, name := range []string{"desktop", "DESKTOP.net.ur.example", fake.list.Devices[1].Sidecar} {
		stdout.Reset()
		if code := cli.main(context.Background(), []string{"ur", "listeners", "--device=" + name}); code != urExitOk {
			t.Fatalf("--device=%s: exit %d", name, code)
		}
		if text := stdout.String(); !strings.Contains(text, "desktop  member") || strings.Contains(text, "laptop  this device") {
			t.Errorf("--device=%s printed:\n%s", name, text)
		}
	}
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "listeners", "--device=nobody"}); code == urExitOk ||
		!strings.Contains(stderr.String(), "not found") {
		t.Errorf("a device no one holds: exit %d, %s", code, stderr.String())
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
	// a claim is wired only where nobody has to ask for one, beside the network's discovery
	args := &urBridgeBuildArgs{}
	wire := &urBridgeWire{args: &urBridgeWireArgs{NetworkId: sidecar.NewId()}}
	network := &urBridgeNetwork{componentSettings: sidecar.DefaultBridgeComponentSettings(), config: &urBridgeConfig{Filer: &sidecar.BridgeFiler{}}}
	if built := args.listenersArgs(wire, network, nil); built.Claimer != nil || built.Discovery != nil || built.Forwards != nil {
		t.Errorf("the default settings wire %+v", built)
	}
	network.componentSettings.AutoAddressEnabled = true
	if built := args.listenersArgs(wire, network, nil); built.Claimer == nil {
		t.Error("no claim where nobody has to ask for one")
	}
}

// Plain island listings ask once like the section's opening, while every read still excludes the own view.
// A live peer and a first unanswered peer are distinct from a file and a device that never published.
func TestUrListenersIslandRefreshOnOpen(t *testing.T) {
	list := testUrListenersList(time.Now())
	list.Lists = sidecar.ListenersAppListsOwn
	list.Devices[1].AskedLive = true
	list.Devices[2].Updated = ""
	list.Devices[2].Badge = sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeOffline)
	fake := &testUrListenersDaemon{t: t, status: &sidecar.DaemonListenersStatusReply{Bound: true, Confirmed: true}, list: list}
	cli, stdout, _ := newTestUrListenersCli(t, fake)
	if code := cli.main(t.Context(), []string{"ur", "listeners"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	views := fake.callsOf(sidecar.DaemonMethodListenersView)
	if len(views) != 2 || len(fake.callsOf(sidecar.DaemonMethodListenersRefresh)) != 1 {
		t.Fatalf("opening calls: %+v", fake.taken())
	}
	for _, view := range views {
		if strings.Contains(view.params, `"include_own_view":true`) {
			t.Errorf("plain listing asked for the own view: %s", view.params)
		}
	}
	if text := stdout.String(); !strings.Contains(text, "asked live") || !strings.Contains(text, "offline") ||
		strings.Contains(text, "no list yet") {
		t.Errorf("island listing: %s", text)
	}
}
