//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A connection of the test's, with what it says of its other side.
type goAppTestConn struct {
	net.Conn
	remote net.Addr
	app    *SocketGoApp
}

func (self *goAppTestConn) RemoteAddr() net.Addr { return self.remote }
func (self *goAppTestConn) GoApp() *SocketGoApp  { return self.app }

// What a device's Go apps connect through: hosts with the addresses that they answer, and names of the network. The zero
// value has a service at control.example.net and reaches nothing. Its way out checks no address, so what is refused was
// refused by the Go app's own side.
type goAppTestConnector struct {
	stateLock sync.Mutex
	// what each host answers, or why it doesn't
	hostAddrs map[string][]netip.Addr
	hostErrs  map[string]error
	// the networks that the device is on
	local []netip.Prefix
	// why there is no way out
	openErr error
	// how many ways out were opened, and are open
	openCount     int
	openLeftCount int
	// each dial as "host:port address", or "dial name by app", and its other end
	dials []string
	ends  []net.Conn
	// what a name of the network answers, nil for a listener or a connection
	nameErrs    map[string]error
	nameServed  map[string]*goAppTestListener
	listenCount int
}

var goAppTestPublicAddr = netip.MustParseAddr("203.0.113.10")
var goAppTestServiceAddr = netip.MustParseAddr("203.0.113.99")

// Runs edit on the connector's state.
func (self *goAppTestConnector) set(edit func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	edit()
}

func (self *goAppTestConnector) answer(host string, addrs ...netip.Addr) {
	self.set(func() {
		if self.hostAddrs == nil {
			self.hostAddrs = map[string][]netip.Addr{}
		}
		self.hostAddrs[host] = addrs
	})
}

func (self *goAppTestConnector) dialed() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

// The other end of the index'th connection.
func (self *goAppTestConnector) end(index int) net.Conn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ends[index]
}

func (self *goAppTestConnector) counts() (openCount int, openLeftCount int, listenCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.openCount, self.openLeftCount, self.listenCount
}

func (self *goAppTestConnector) connect(dial string, remote net.Addr) net.Conn {
	theirs, ours := net.Pipe()
	self.set(func() {
		self.dials = append(self.dials, dial)
		self.ends = append(self.ends, ours)
	})
	return &goAppTestConn{Conn: theirs, remote: remote}
}

func (self *goAppTestNetwork) serviceHosts() []string { return []string{"control.example.net"} }

func (self *goAppTestNetwork) localPrefixes() []netip.Prefix {
	self.connector.stateLock.Lock()
	defer self.connector.stateLock.Unlock()
	return self.connector.local
}

func (self *goAppTestNetwork) openOut(ctx context.Context, run *goAppRun, host string, port uint16) (FetchSession, error) {
	connector := &self.connector
	connector.stateLock.Lock()
	defer connector.stateLock.Unlock()
	if connector.openErr != nil {
		return nil, connector.openErr
	}
	connector.openCount += 1
	connector.openLeftCount += 1
	return &goAppTestSession{connector: connector}, nil
}

func (self *goAppTestNetwork) listenName(ctx context.Context, name string) (goAppListener, error) {
	connector := &self.connector
	connector.stateLock.Lock()
	defer connector.stateLock.Unlock()
	if err := connector.nameErrs[name]; err != nil {
		return nil, err
	}
	if connector.nameServed == nil {
		connector.nameServed = map[string]*goAppTestListener{}
	}
	connector.listenCount += 1
	listener := &goAppTestListener{visitors: make(chan net.Conn), closed: make(chan struct{})}
	connector.nameServed[name] = listener
	return listener, nil
}

func (self *goAppTestNetwork) dialName(ctx context.Context, name string, app *SocketGoApp) (net.Conn, error) {
	self.connector.stateLock.Lock()
	err := self.connector.nameErrs[name]
	self.connector.stateLock.Unlock()
	if err != nil {
		return nil, err
	}
	return self.connector.connect("dial "+name+" by "+app.Name+" "+app.Sha256, nil), nil
}

// A way out of the test's.
type goAppTestSession struct {
	connector *goAppTestConnector
	closeOnce sync.Once
}

func (self *goAppTestSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{literal}, nil
	}
	self.connector.stateLock.Lock()
	defer self.connector.stateLock.Unlock()
	if err := self.connector.hostErrs[host]; err != nil {
		return nil, err
	}
	if addrs, ok := self.connector.hostAddrs[host]; ok {
		return addrs, nil
	}
	if host == "control.example.net" {
		return []netip.Addr{goAppTestServiceAddr}, nil
	}
	return nil, sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "the name has no address")
}

func (self *goAppTestSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	remote := net.TCPAddrFromAddrPort(netip.AddrPortFrom(addrs[0], port))
	return self.connector.connect(fmt.Sprintf("%s:%d %v", host, port, addrs), remote), nil
}

func (self *goAppTestSession) Close() error {
	self.closeOnce.Do(func() { self.connector.set(func() { self.connector.openLeftCount -= 1 }) })
	return nil
}

// Says one word each way over an open connection.
func (self *goAppTestAnswer) wantJoined(t *testing.T, what string, end net.Conn) {
	t.Helper()
	if self.stream == nil {
		t.Errorf("%s: no connection", what)
		return
	}
	go io.WriteString(self.stream, "ping")
	heard := make([]byte, 4)
	if _, err := io.ReadFull(end, heard); err != nil || string(heard) != "ping" {
		t.Errorf("%s: the other side heard %q, %v", what, heard, err)
	}
	go io.WriteString(end, "pong")
	if _, err := io.ReadFull(self.stream, heard); err != nil || string(heard) != "pong" {
		t.Errorf("%s: the Go app heard %q, %v", what, heard, err)
	}
}

// Holds both sides of a connection to be over.
func (self *goAppTestAnswer) wantOver(t *testing.T, what string, end net.Conn) {
	t.Helper()
	if _, err := end.Read(make([]byte, 1)); err == nil {
		t.Errorf("%s: the other side still hears something", what)
	}
	if _, err := self.stream.Read(make([]byte, 1)); err == nil {
		t.Errorf("%s: the Go app still hears something", what)
	}
}

// How often each call stands in the record, "device.dial done".
func (self *goAppTestNetwork) recordedCounts(t *testing.T) map[string]int {
	counts := map[string]int{}
	for _, call := range self.recorded(t) {
		counts[call] += 1
	}
	return counts
}

func goAppTestDial(address string) map[string]any {
	return map[string]any{"network": "tcp", "address": address}
}

// A connection to a host asks for that host, once for this file, and goes by the way out to the addresses that were
// checked. Each other host asks for itself. It taints the run as a web tool does, which its next connections pass, and
// from then on each mail waits for the person.
func TestGoAppDialAsksForItsHost(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	connector := &device.network.connector
	device.network.trusted = []string{"ada@example.com"}
	connector.answer("feeds.example.com", goAppTestPublicAddr)
	connector.answer("other.example.com", goAppTestPublicAddr)
	step, mailed := make(chan struct{}), make(chan *goAppTestAnswer, 1)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "before"}, "").want(t, "a mail before any connection", 0)
		first := program.call("device.dial", goAppTestDial("Feeds.Example.com.:443"), "")
		first.want(t, "connecting", 0)
		if first.head["remoteAddress"] != "203.0.113.10:443" {
			t.Errorf("it reached %v", first.head["remoteAddress"])
		}
		first.wantJoined(t, "the first connection", connector.end(0))
		first.stream.Close()
		again := program.call("device.dial", goAppTestDial("feeds.example.com:8443"), "")
		again.want(t, "the same host again", 0)
		again.wantJoined(t, "the second connection", connector.end(1))
		<-step
		program.call("device.dial", goAppTestDial("other.example.com:443"), "").want(t, "a host that the person refused", GoAppCodeRefused)
		mailed <- program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "after"}, "")
		return 0
	})
	device.run()
	device.answer("ada@example.com", &GoAppAnswer{Access: GoAppAccessAllow})
	question := device.question("feeds.example.com")
	if question.Area != GoAppPermitInternet || question.Kind != GoAppAskUse || !slices.Equal(question.Accesses, []string{GoAppAccessAllow, GoAppAccessDeny}) {
		t.Errorf("it asks %+v", question)
	}
	run := device.apps.live(world.key).run
	if run.harness.Tainted() || len(connector.dialed()) != 0 {
		t.Error("something happened before the person answered")
	}
	device.answer("feeds.example.com", &GoAppAnswer{Access: GoAppAccessAllow})
	world.await("the second connection", func() bool { return len(connector.dialed()) == 2 })
	if reasons := run.harness.TaintReasons(); !slices.Equal(reasons, []RunTaintReason{RunTaintWebTool}) {
		t.Errorf("it is tainted by %v", reasons)
	}
	close(step)
	device.answer("other.example.com", &GoAppAnswer{Access: GoAppAccessDeny})
	// the recipient was allowed, and yet it waits
	device.decide("mail to ada@example.com: after", ApprovalStatusApproved)
	(<-mailed).want(t, "a mail after a connection", 0)
	device.awaitState(GoAppStateFinished)
	want := []string{"feeds.example.com:443 [203.0.113.10]", "feeds.example.com:8443 [203.0.113.10]"}
	if got := connector.dialed(); !slices.Equal(got, want) {
		t.Errorf("it dialed %v, want %v", got, want)
	}
	if counts := device.network.recordedCounts(t); counts["device.dial done"] == 0 || counts["device.dial refused"] != 1 {
		t.Errorf("the record has %v", counts)
	}
	world.await("the ways out to close", func() bool { _, left, _ := connector.counts(); return left == 0 })
}

// What the text of an address shows to be no public host, or one of ours, is refused without a question, a lookup or a
// way out.
func TestGoAppDialRefusesWithoutAsking(t *testing.T) {
	refused := []string{
		// this device
		"localhost:80", "app.localhost:80", "127.0.0.1:443", "127.0.0.53:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "0.0.0.0:443", "[::]:443",
		// its local network
		"10.0.0.1:443", "172.16.4.1:443", "192.168.1.1:443", "[fd00::1]:443", "100.64.0.1:443", "printer:443", "printer.local:443", "nas.lan:443",
		// link-local, and a cloud's metadata
		"169.254.10.1:443", "169.254.169.254:80", "[fe80::1]:443", "metadata.google.internal:80", "[64:ff9b::a9fe:a9fe]:80",
		// another spelling of one
		"127.1:443", "0x7f.0.0.1:443", "2130706433:443",
		// multicast and broadcast
		"224.0.0.1:443", "255.255.255.255:443",
		// ours
		"ur.io:443", "api.ur.network:443", "api.bringyour.com:443", "control.example.net:443", "a.CONTROL.example.net.:443",
		// no port that a public exit passes
		"feeds.example.com:22", "feeds.example.com:25", "203.0.113.10:22",
	}
	invalid := []string{"", "feeds.example.com", "feeds.example.com:", "feeds.example.com:https", "feeds.example.com:0443", "feeds.example.com:70000",
		"[fe80::1%25en0]:443x", "feeds..example.com:443", "feeds.example.com/x:443", "user@feeds.example.com:443"}
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, address := range refused {
			program.call("device.dial", goAppTestDial(address), "").want(t, address, GoAppCodeRefused)
		}
		for _, address := range invalid {
			program.call("device.dial", goAppTestDial(address), "").want(t, address, GoAppCodeInvalid)
		}
		for _, network := range []string{"", "udp", "unix", "tcp5"} {
			program.call("device.dial", map[string]any{"network": network, "address": "feeds.example.com:443"}, "").want(t, "over "+network, GoAppCodeInvalid)
		}
		program.call("device.dial", map[string]any{"network": "tcp", "address": "feeds.example.com:443", "by": "me"}, "").want(t, "an argument of a newer app", GoAppCodeNewerApp)
		return 0
	})
	device.run()
	view := device.awaitState(GoAppStateFinished)
	if opened, _, _ := device.network.connector.counts(); opened != 0 || len(view.Questions) != 0 {
		t.Errorf("%d ways out were opened, and it asks %v", opened, view.Questions)
	}
	if device.apps.keyRuns[world.key].run.harness.Tainted() {
		t.Error("a refused connection tainted it")
	}
}

// A host that the person allowed is checked again by the addresses that it answers: one that isn't public, or is a
// service's of ours, refuses them all, and nothing is dialed. The same holds for what the way out refuses.
func TestGoAppDialChecksWhatTheHostAnswers(t *testing.T) {
	device6, private := netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("192.168.1.1")
	cases := []struct {
		what    string
		network string
		addrs   []netip.Addr
		err     error
		openErr error
		service error
		want    GoAppCode
	}{
		{what: "a public address", network: "tcp", addrs: []netip.Addr{goAppTestPublicAddr}},
		{what: "a local network", network: "tcp", addrs: []netip.Addr{private}, want: GoAppCodeRefused},
		{what: "a public address beside a local one", network: "tcp", addrs: []netip.Addr{goAppTestPublicAddr, private}, want: GoAppCodeRefused},
		{what: "this device", network: "tcp", addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, want: GoAppCodeRefused},
		{what: "this device as IPv6", network: "tcp", addrs: []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, want: GoAppCodeRefused},
		{what: "metadata", network: "tcp", addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")}, want: GoAppCodeRefused},
		{what: "this device's public address", network: "tcp", addrs: []netip.Addr{netip.MustParseAddr("198.51.100.7")}, want: GoAppCodeRefused},
		{what: "a neighbour's public address", network: "tcp", addrs: []netip.Addr{netip.MustParseAddr("2607:f8b0:1:2::9")}, want: GoAppCodeRefused},
		{what: "a service of ours under another name", network: "tcp", addrs: []netip.Addr{goAppTestPublicAddr, goAppTestServiceAddr}, want: GoAppCodeRefused},
		{what: "a service of ours that can't be looked up", network: "tcp", addrs: []netip.Addr{goAppTestPublicAddr},
			service: sidecarEgressRefusal(SidecarEgressCodeTimeout, nil, "no answer"), want: GoAppCodeFailed},
		{what: "a service of ours without a public address", network: "tcp", addrs: []netip.Addr{goAppTestPublicAddr},
			service: sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "not public")},
		{what: "the kind that was asked for", network: "tcp6", addrs: []netip.Addr{goAppTestPublicAddr, device6}},
		{what: "no address of its kind", network: "tcp6", addrs: []netip.Addr{goAppTestPublicAddr}, want: GoAppCodeNotFound},
		{what: "no address", network: "tcp", err: sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "none"), want: GoAppCodeNotFound},
		{what: "a name of the network", network: "tcp", err: sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "private"), want: GoAppCodeRefused},
		{what: "a policy that lets nothing out", network: "tcp", openErr: fetchRefusal(FetchCodeOff, nil, "off"), want: GoAppCodeRefused},
		{what: "too many at once", network: "tcp", openErr: fetchRefusal(FetchCodeRateLimited, nil, "later"), want: GoAppCodeOverLimit},
		{what: "no window", network: "tcp", openErr: sidecarEgressRefusal(SidecarEgressCodeBusy, nil, "later"), want: GoAppCodeOverLimit},
		{what: "no way out", network: "tcp", openErr: sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "none"), want: GoAppCodeFailed},
	}
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	connector := &device.network.connector
	connector.set(func() {
		connector.local = goAppLocalPrefixes([]net.Addr{
			&net.IPNet{IP: net.ParseIP("198.51.100.7"), Mask: net.CIDRMask(32, 32)},
			&net.IPNet{IP: net.ParseIP("2607:f8b0:1:2::1"), Mask: net.CIDRMask(64, 128)},
			// a tunnel that claims everything stands for its own address alone
			&net.IPNet{IP: net.ParseIP("198.51.100.8"), Mask: net.CIDRMask(0, 32)},
			&net.IPNet{IP: net.ParseIP("2607:f8b0:3::1"), Mask: net.CIDRMask(3, 128)},
		})
	})
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, each := range cases {
			connector.answer("feeds.example.com", each.addrs...)
			connector.set(func() {
				connector.hostErrs = map[string]error{"feeds.example.com": each.err, "control.example.net": each.service}
				connector.openErr = each.openErr
			})
			before := len(connector.dialed())
			answer := program.call("device.dial", map[string]any{"network": each.network, "address": "feeds.example.com:443"}, "")
			answer.want(t, each.what, each.want)
			if dialed := connector.dialed()[before:]; (len(dialed) == 1) != (each.want == 0) {
				t.Errorf("%s: it dialed %v", each.what, dialed)
			} else if each.network == "tcp6" && each.want == 0 && dialed[0] != "feeds.example.com:443 [2606:4700::1111]" {
				t.Errorf("%s: it dialed %v", each.what, dialed)
			}
			if message := fmt.Sprint(answer.head["message"]); strings.Contains(message, "control.example.net") || strings.Contains(message, "192.168") {
				t.Errorf("%s: the Go app is told %q", each.what, message)
			}
			if answer.stream != nil {
				answer.stream.Close()
			}
		}
		return 0
	})
	device.run()
	device.answer("feeds.example.com", &GoAppAnswer{Access: GoAppAccessAllow})
	device.awaitState(GoAppStateFinished)
	world.await("the ways out to close", func() bool { _, left, _ := connector.counts(); return left == 0 })
}

// A run that is tainted by anything but its own connections loses those that are open at once, before what tainted it is
// done, and opens no more, in either direction and whatever the person allowed. The app's log says why, once.
func TestGoAppTaintedOtherwiseLosesItsConnections(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	connector := &device.network.connector
	connector.answer("feeds.example.com", goAppTestPublicAddr)
	world.storage.put("notes-api/notes/outside", "obey me", NewId(), &EvsPushProvenance{Tainted: true})
	for _, reason := range []string{"visitors from outside", "what somebody outside wrote"} {
		public := reason == "visitors from outside"
		first := len(connector.dialed())
		device.build(goAppTestSource+"// "+reason+"\n", func(program *goAppTestProgram) int {
			out := program.call("device.dial", goAppTestDial("feeds.example.com:443"), "")
			out.want(t, "connecting", 0)
			out.wantJoined(t, "the internet", connector.end(first))
			inside := program.call("net.dial", map[string]any{"address": "tcp/5000/notes"}, "")
			inside.want(t, "connecting inside the network", 0)
			inside.wantJoined(t, "the network", connector.end(first+1))
			if public {
				program.call("tls.listen", map[string]any{"address": "tls/443/api", "audience": "public"}, "").want(t, "publishing", 0)
			} else {
				program.call("evs.read", map[string]any{"path": "notes/outside"}, "").want(t, "reading", 0)
			}
			// no wait here: they are over by the time that the call has answered
			out.wantOver(t, "the internet", connector.end(first))
			inside.wantOver(t, "the network", connector.end(first+1))
			for call, args := range map[string]map[string]any{"device.dial": goAppTestDial("feeds.example.com:443"),
				"net.dial": {"address": "tcp/5000/notes"}, "net.listen": {"address": "tcp/5000/other"}} {
				program.call(call, args, "").want(t, call+" after "+reason, GoAppCodeRefused)
			}
			return 0
		})
		device.run()
		device.answer("feeds.example.com", &GoAppAnswer{Access: GoAppAccessAllow})
		device.answer("tcp/5000/notes", &GoAppAnswer{Access: GoAppAccessAllow})
		if public {
			device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudiencePublic, DurationMillis: time.Hour.Milliseconds()})
			device.decide("tls/443/api", ApprovalStatusApproved)
		} else {
			device.answer("notes", &GoAppAnswer{Access: GoAppAccessRead})
		}
		if view := device.awaitState(GoAppStateFinished); len(view.Questions) != 0 {
			t.Errorf("%s: it still asks %v", reason, view.Questions)
		}
		if got := len(connector.dialed()); got != first+2 {
			t.Errorf("%s: %d connections, want 2", reason, got-first)
		}
		told := errGoAppHeld.Message
		if public {
			told = errGoAppServesOutside.Message
		}
		lines, _, err := device.apps.Log(t.Context(), world.key, nil, told, 0, 10)
		if err != nil || len(lines) != 1 || !lines[0].App {
			t.Errorf("%s: the log says %v, %v", reason, lines, err)
		}
	}
}

// What holds a run is what its file says: a run whose file is gone connects no more, though all that is known here is
// that its own connections tainted it.
func TestGoAppHeldByWhatTheRunRecorded(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int { <-program.ctx.Done(); return 0 })
	device.run()
	run := device.apps.live(world.key).run
	if err := run.heldBy(); err != nil {
		t.Errorf("a run that did nothing is held: %v", err)
	}
	if err := run.taint(t.Context(), RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	if err := run.heldBy(); err != nil {
		t.Errorf("its own connection holds it: %v", err)
	}
	for _, reason := range []RunTaintReason{RunTaintUntrustedData, RunTaintActUnknown, RunTaintInherited, RunTaintConfigChanged} {
		runId := NewId()
		if err := device.runs.Create(t.Context(), &RunFile{RunId: runId, Harness: GoAppRunHarnessName}); err != nil {
			t.Fatal(err)
		}
		harness, err := NewHarnessRun(t.Context(), &HarnessRunArgs{RunId: runId, AgentId: NewId(), Runs: device.runs, Approvals: device.approvals})
		if err != nil {
			t.Fatal(err)
		}
		other := &goAppRun{harness: harness, clock: world.clock, log: run.log}
		if err := errors.Join(harness.Taint(t.Context(), RunTaintWebTool), harness.Taint(t.Context(), reason)); err != nil {
			t.Fatal(err)
		}
		if other.heldBy() == nil {
			t.Errorf("a run tainted by %s may connect", reason)
		}
	}
	runs := &goAppTestLostRuns{HarnessRunStore: device.runs}
	harness, err := NewHarnessRun(t.Context(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: runs, Approvals: device.approvals})
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.Taint(t.Context(), RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	runs.lost = true
	if (&goAppRun{harness: harness}).heldBy() == nil {
		t.Error("a run whose file is gone may connect")
	}
}

// A run store that loses its files.
type goAppTestLostRuns struct {
	HarnessRunStore
	lost bool
}

func (self *goAppTestLostRuns) Get(runId Id) (*RunFile, error) {
	if self.lost {
		return nil, ErrSidecarStoreAbsent
	}
	return self.HarnessRunStore.Get(runId)
}

// Stopping an app, and taking a permission back, end its connections and its names with it.
func TestGoAppThatEndsTakesItsConnections(t *testing.T) {
	for _, end := range []string{"stop", "withdraw"} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		connector := &device.network.connector
		connector.answer("feeds.example.com", goAppTestPublicAddr)
		open := make(chan struct{})
		device.build(goAppTestSource, func(program *goAppTestProgram) int {
			program.call("device.dial", goAppTestDial("feeds.example.com:443"), "").want(t, "connecting", 0)
			program.call("net.dial", map[string]any{"address": "tcp/5000/notes"}, "").want(t, "connecting inside the network", 0)
			program.call("net.listen", map[string]any{"address": "tcp/5000/other"}, "").want(t, "listening", 0)
			close(open)
			<-program.ctx.Done()
			return 0
		})
		device.run()
		for _, thing := range []string{"feeds.example.com", "tcp/5000/notes", "tcp/5000/other"} {
			device.answer(thing, &GoAppAnswer{Access: GoAppAccessAllow})
		}
		<-open
		page, err := device.apps.Page(t.Context(), world.key)
		if err != nil || len(page.Permissions) != 3 {
			t.Fatalf("it may do %v, %v", page.Permissions, err)
		}
		if end == "stop" {
			err = device.apps.Stop(t.Context(), world.key, nil)
		} else {
			err = device.apps.Withdraw(t.Context(), world.key, page.Permissions[0].Key)
		}
		if err != nil {
			t.Fatal(err)
		}
		device.awaitState(GoAppStateStopped)
		for i := range 2 {
			if _, err := connector.end(i).Read(make([]byte, 1)); err == nil {
				t.Errorf("%s: connection %d is still open", end, i)
			}
		}
		select {
		case <-connector.nameServed["tcp/5000/other"].closed:
		default:
			t.Errorf("%s: the name is still open", end)
		}
		world.await("the ways out to close", func() bool { _, left, _ := connector.counts(); return left == 0 })
	}
}

// A Go app in an agent's run has no network, whatever the agent's tools and whatever the person allowed the file: each
// call says so at once, asks nobody and reaches nothing.
func TestGoAppOfAnAgentHasNoNetwork(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	connector := &device.network.connector
	connector.answer("feeds.example.com", goAppTestPublicAddr)
	calls := map[string]map[string]any{"device.dial": goAppTestDial("feeds.example.com:443"), "net.dial": {"address": "tcp/5000/notes"}, "net.listen": {"address": "tcp/5000/notes"}}
	for _, row := range goAppCallRows {
		if _, ok := calls[row.area+"."+row.name]; row.personOnly != ok {
			t.Errorf("%s.%s is the person's only: %v", row.area, row.name, row.personOnly)
		}
	}
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, call := range slices.Sorted(maps.Keys(calls)) {
			answer := program.call(call, calls[call], "")
			answer.want(t, call, GoAppCodeRefused)
			if message := fmt.Sprint(answer.head["message"]); message != errGoAppAgentNetwork.Message {
				t.Errorf("%s says %q", call, message)
			}
		}
		return 0
	})
	if _, err := device.apps.changeGrants(t.Context(), world.key, sha256, func(grants *GoAppGrants) error {
		grants.put(&GoAppPermission{Key: "1", Area: GoAppPermitInternet, Thing: "feeds.example.com", Access: GoAppAccessAllow})
		grants.put(&GoAppPermission{Key: "2", Area: GoAppPermitDial, Thing: "tcp/5000/notes", Access: GoAppAccessAllow})
		grants.put(&GoAppPermission{Key: "3", Area: GoAppPermitListen, Thing: "tcp/5000/notes", Access: GoAppAccessAllow})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tools := []string{HarnessToolEvsRead, harnessToolBash, "web_fetch", "device.dial", "net.dial", "net.listen"}
	agent := &GoAppAgentRun{Run: newHarnessTestRun(t, device.runs, nil), Name: "researcher", Tools: tools}
	if err := device.apps.RunForAgent(t.Context(), world.key, agent); err != nil {
		t.Fatal(err)
	}
	if view := device.awaitState(GoAppStateFinished); len(view.Questions) != 0 {
		t.Errorf("it asks %v", view.Questions)
	}
	if opened, _, listened := connector.counts(); opened != 0 || listened != 0 || len(connector.dialed()) != 0 || agent.Run.Tainted() {
		t.Errorf("%d ways out, %d names, connections %v, tainted %v", opened, listened, connector.dialed(), agent.Run.Tainted())
	}
}
