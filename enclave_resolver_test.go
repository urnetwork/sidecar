//go:build !ios_extension && !sidecar_http

package sidecar

// The enclave's resolver (enclave_resolver.go) on fake sessions and a fake overlay resolver, T1: DESIGN-COMPUTE §11.8's
// Default egress row and §11.10's container's boundary (ENC-1, IMP-10). Public names are answered by the mode in force
// alone and refused under none; private ones go to the overlay's resolver whatever the mode; one session serves a
// burst and ends as it idles, fails or its mode moves; and the listener answers the container and no other.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// How long a wait here may take.
const testEnclaveResolverTimeout = 10 * time.Second

// One session's lookups, answered by its world.
type testEnclaveResolverSession struct {
	world     *testEnclaveResolverWorld
	closeOnce sync.Once
	closed    chan struct{}
}

// The world's answer for host.
func (self *testEnclaveResolverSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return self.world.resolve(ctx, host)
}

// Refused: the resolver only looks names up.
func (self *testEnclaveResolverSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return nil, errors.New("the resolver dials nothing public")
}

// Notes the session's end, once.
func (self *testEnclaveResolverSession) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

// A clock whose timers the test fires.
type testEnclaveResolverClock struct {
	RealClock

	stateLock sync.Mutex
	timers    []*testEnclaveResolverTimer
}

// One wait of the test's clock: how long, what it runs, and whether it was stopped.
type testEnclaveResolverTimer struct {
	wait    time.Duration
	fire    func()
	stopped bool
}

// Keeps the timer for the test to fire.
func (self *testEnclaveResolverClock) AfterFunc(wait time.Duration, fire func()) func() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	timer := &testEnclaveResolverTimer{wait: wait, fire: fire}
	self.timers = append(self.timers, timer)
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stopped := !timer.stopped
		timer.stopped = true
		return stopped
	}
}

// The timers still running.
func (self *testEnclaveResolverClock) running() []*testEnclaveResolverTimer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.timers), func(timer *testEnclaveResolverTimer) bool { return timer.stopped })
}

// A resolver whose mode, public answers and overlay the test sets.
type testEnclaveResolverWorld struct {
	t        *testing.T
	resolver *EnclaveResolver
	clock    *testEnclaveResolverClock
	sessions chan *testEnclaveResolverSession

	stateLock sync.Mutex
	route     *WebFetchEnclaveRoute
	openErr   error
	answer    func(ctx context.Context, host string) ([]netip.Addr, error)
	hosts     []string
	private   *EnclaveResolverPrivate
}

// A resolver in mode, its overlay and public answers the test's to set.
func newTestEnclaveResolverWorld(t *testing.T, mode WebFetchEnclaveMode) *testEnclaveResolverWorld {
	t.Helper()
	self := &testEnclaveResolverWorld{t: t, clock: &testEnclaveResolverClock{}, sessions: make(chan *testEnclaveResolverSession, 16)}
	self.setMode(mode)
	self.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	})
	self.resolver = newEnclaveResolver(t.Context(), &enclaveResolverArgs{
		Clock: self.clock,
		Route: func() (*WebFetchEnclaveRoute, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.route == nil {
				return nil, ErrEnclaveEgressNotApplied
			}
			route := *self.route
			return &route, nil
		},
		Open: func(ctx context.Context) (FetchSession, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.openErr != nil {
				return nil, self.openErr
			}
			session := &testEnclaveResolverSession{world: self, closed: make(chan struct{})}
			self.sessions <- session
			return session, nil
		},
		Private: func() *EnclaveResolverPrivate {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.private
		},
	})
	t.Cleanup(self.resolver.Close)
	return self
}

// Notes the host and gives the answer set last.
func (self *testEnclaveResolverWorld) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	answer := func() func(context.Context, string) ([]netip.Addr, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.hosts = append(self.hosts, host)
		return self.answer
	}()
	return answer(ctx, host)
}

// The mode in force, empty for one not applied.
func (self *testEnclaveResolverWorld) setMode(mode WebFetchEnclaveMode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.route = nil
	if mode != "" {
		self.route = &WebFetchEnclaveRoute{Mode: mode}
	}
}

// Has public lookups answered by answer from now on.
func (self *testEnclaveResolverWorld) setAnswer(answer func(ctx context.Context, host string) ([]netip.Addr, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = answer
}

// The hosts looked up so far.
func (self *testEnclaveResolverWorld) looked() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.hosts)
}

// One question's bytes, with the size its asker takes where ednsSize is not zero.
func testEnclaveResolverQuestion(t *testing.T, name string, questionType dnsmessage.Type, ednsSize int) []byte {
	t.Helper()
	message := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 4711, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name), Type: questionType, Class: dnsmessage.ClassINET,
		}},
	}
	if ednsSize != 0 {
		header := dnsmessage.ResourceHeader{}
		if err := header.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatal(err)
		}
		message.Additionals = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.OPTResource{}}}
	}
	packed, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

// The answer to a question of name, unpacked, with its addresses.
func (self *testEnclaveResolverWorld) ask(name string, questionType dnsmessage.Type) (*dnsmessage.Message, []netip.Addr) {
	self.t.Helper()
	return testEnclaveResolverAnswer(self.t, self.resolver.Answer(self.t.Context(), testEnclaveResolverQuestion(self.t, name, questionType, 0), true))
}

// The answer's message and its addresses, once it is held to the question the tests ask.
func testEnclaveResolverAnswer(t *testing.T, answer []byte) (*dnsmessage.Message, []netip.Addr) {
	t.Helper()
	message := &dnsmessage.Message{}
	if err := message.Unpack(answer); err != nil {
		t.Fatalf("an answer of %d bytes: %v", len(answer), err)
	}
	if !message.Response || message.ID != 4711 {
		t.Fatalf("no answer to the question: %+v", message.Header)
	}
	addrs := []netip.Addr{}
	for _, resource := range message.Answers {
		if resource.Header.TTL != 30 {
			t.Fatalf("an answer that lives %d s", resource.Header.TTL)
		}
		addrs = append(addrs, netip.AddrFrom4(resource.Body.(*dnsmessage.AResource).A))
	}
	return message, addrs
}

// The one session opened since the last call.
func (self *testEnclaveResolverWorld) session() *testEnclaveResolverSession {
	self.t.Helper()
	select {
	case session := <-self.sessions:
		return session
	default:
		self.t.Fatal("no session was opened")
		return nil
	}
}

// Waits for done, and fails the test with what when it takes too long.
func awaitTestEnclaveResolver(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(testEnclaveResolverTimeout):
		t.Fatal(what)
	}
}

// Under none, and before a mode is applied, every public name is refused and no session is opened.
func TestEnclaveResolverRefusesPublicNamesWhereNothingLeaves(t *testing.T) {
	world := newTestEnclaveResolverWorld(t, "")
	for _, questionType := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		if message, addrs := world.ask("www.shop.example.", questionType); message.RCode != dnsmessage.RCodeRefused || len(addrs) != 0 {
			t.Fatalf("with no mode applied %v was answered %v %v", questionType, message.RCode, addrs)
		}
	}
	if _, err := world.resolver.PublicAddresses(t.Context(), "www.shop.example"); !errors.Is(err, ErrEnclaveEgressNotApplied) {
		t.Fatalf("an import's setup resolved with no mode applied: %v", err)
	}
	world.stateLock.Lock()
	world.route, world.openErr = &WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeNone}, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "none")
	world.stateLock.Unlock()
	if message, addrs := world.ask("www.shop.example.", dnsmessage.TypeA); message.RCode == dnsmessage.RCodeSuccess || len(addrs) != 0 {
		t.Fatalf("under none a public name was answered %v %v", message.RCode, addrs)
	}
	if len(world.sessions) != 0 || len(world.looked()) != 0 {
		t.Fatalf("%d sessions opened, %v looked up", len(world.sessions), world.looked())
	}
}

// A burst of public names leaves by one session of the mode in force, answered with its IPv4 addresses alone; no other
// type is answered as absent.
func TestEnclaveResolverAnswersByTheModesSession(t *testing.T) {
	world := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeAuto)
	world.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "www.shop.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("203.0.113.8")}, nil
		case "six.shop.example":
			return []netip.Addr{netip.MustParseAddr("2001:db8::7")}, nil
		case "inside.shop.example":
			return nil, sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "an address of the inside")
		}
		return nil, sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "no such host")
	})
	want := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8")}
	if message, addrs := world.ask("WWW.shop.example.", dnsmessage.TypeA); message.RCode != dnsmessage.RCodeSuccess || !slices.Equal(addrs, want) {
		t.Fatalf("answered %v %v", message.RCode, addrs)
	}
	for _, name := range []string{"six.shop.example.", "gone.shop.example."} {
		if message, addrs := world.ask(name, dnsmessage.TypeA); message.RCode != dnsmessage.RCodeSuccess || len(addrs) != 0 {
			t.Fatalf("%s was answered %v %v", name, message.RCode, addrs)
		}
	}
	if message, _ := world.ask("inside.shop.example.", dnsmessage.TypeA); message.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("a refused address was answered %v", message.RCode)
	}
	if message, addrs := world.ask("www.shop.example.", dnsmessage.TypeAAAA); message.RCode != dnsmessage.RCodeSuccess || len(addrs) != 0 {
		t.Fatalf("AAAA was answered %v %v", message.RCode, addrs)
	}
	if message, _ := world.ask("www.shop.example.", dnsmessage.TypeMX); message.RCode != dnsmessage.RCodeNotImplemented {
		t.Fatalf("MX was answered %v", message.RCode)
	}
	world.session()
	if len(world.sessions) != 0 {
		t.Fatal("a burst opened more than one session")
	}
	if addrs, err := world.resolver.PublicAddresses(t.Context(), "www.shop.example"); err != nil || !slices.Equal(addrs, want) {
		t.Fatalf("an import's setup resolved %v: %v", addrs, err)
	}
}

// A lookup whose mode moved under it answers nothing, and the next question ends the old mode's session.
func TestEnclaveResolverRefusesALookupItsModeMovedUnder(t *testing.T) {
	world := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeDirect)
	world.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		world.setMode("")
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	})
	if message, addrs := world.ask("www.shop.example.", dnsmessage.TypeA); message.RCode == dnsmessage.RCodeSuccess || len(addrs) != 0 {
		t.Fatalf("a mode that closed under the lookup was answered %v %v", message.RCode, addrs)
	}
	direct := world.session()
	if _, err := world.resolver.PublicAddresses(t.Context(), "www.shop.example"); err == nil {
		t.Fatal("a closed mode resolved")
	}
	awaitTestEnclaveResolver(t, direct.closed, "the closed mode's session stayed open")

	world.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	})
	world.setMode(WebFetchEnclaveModeAuto)
	if _, err := world.resolver.PublicAddresses(t.Context(), "www.shop.example"); err != nil {
		t.Fatal(err)
	}
	auto := world.session()
	world.setMode(WebFetchEnclaveModeDirect)
	if _, err := world.resolver.PublicAddresses(t.Context(), "www.shop.example"); err != nil {
		t.Fatal(err)
	}
	awaitTestEnclaveResolver(t, auto.closed, "auto's session served direct")
	world.session()
}

// A session ends once it idles, and one that failed serves no other lookup; Close ends what is left.
func TestEnclaveResolverEndsIdleAndFailedSessions(t *testing.T) {
	world := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeAuto)
	lookup := func() error {
		_, err := world.resolver.PublicAddresses(t.Context(), "www.shop.example")
		return err
	}
	if err := errors.Join(lookup(), lookup()); err != nil {
		t.Fatal(err)
	}
	idle := world.session()
	timers := world.clock.running()
	if len(timers) != 1 || timers[0].wait != DefaultEnclaveResolverSettings().SessionIdleTimeout {
		t.Fatalf("%d idle waits run", len(timers))
	}
	timers[0].fire()
	awaitTestEnclaveResolver(t, idle.closed, "an idle session stayed open")

	world.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the exit went")
	})
	if message, _ := world.ask("www.shop.example.", dnsmessage.TypeA); message.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("a failed session's lookup was answered %v", message.RCode)
	}
	awaitTestEnclaveResolver(t, world.session().closed, "a failed session stayed open")

	world.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	})
	if err := lookup(); err != nil {
		t.Fatal(err)
	}
	last := world.session()
	world.resolver.Close()
	select {
	case <-last.closed:
	default:
		t.Fatal("Close left a session open")
	}
	if lookup() == nil {
		t.Fatal("a closed resolver resolved")
	}
}

// A question that is none is dropped, one that does not read is refused as such, and an answer past what its asker
// takes over UDP says to ask over TCP, which carries it whole.
func TestEnclaveResolverKeepsToTheProtocol(t *testing.T) {
	world := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeAuto)
	many := []netip.Addr{}
	for i := range 60 {
		many = append(many, netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}))
	}
	world.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) { return many, nil })
	question := testEnclaveResolverQuestion(t, "www.shop.example.", dnsmessage.TypeA, 0)
	if message, addrs := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), question, true)); !message.Truncated || len(addrs) != 0 {
		t.Fatalf("over UDP %d addresses, truncated %t", len(addrs), message.Truncated)
	}
	if message, addrs := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), question, false)); message.Truncated || !slices.Equal(addrs, many) {
		t.Fatalf("over TCP %d addresses, truncated %t", len(addrs), message.Truncated)
	}
	sized := testEnclaveResolverQuestion(t, "www.shop.example.", dnsmessage.TypeA, 4096)
	if message, addrs := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), sized, true)); message.Truncated ||
		!slices.Equal(addrs, many) || len(message.Additionals) != 1 {
		t.Fatalf("to an asker of a larger answer %d addresses, truncated %t, %d extras", len(addrs), message.Truncated, len(message.Additionals))
	}
	if answer := world.resolver.Answer(t.Context(), question[:5], true); answer != nil {
		t.Fatalf("a torn header was answered %x", answer)
	}
	if message, _ := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), question[:12], true)); message.RCode != dnsmessage.RCodeFormatError {
		t.Fatalf("a torn question was answered %v", message.RCode)
	}
	response := slices.Clone(question)
	response[2] |= 0x80
	if answer := world.resolver.Answer(t.Context(), response, true); answer != nil {
		t.Fatalf("a response was answered %x", answer)
	}
	if len(world.looked()) != 3 {
		t.Fatalf("looked up %v", world.looked())
	}
}

// Private names go to the overlay's resolver as they came and back as it answered, under none as under any mode and
// over either transport, and are never looked up in public; the listener answers the container alone.
func TestEnclaveResolverSendsPrivateNamesToTheOverlay(t *testing.T) {
	overlayWorld := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeAuto)
	overlayWorld.setAnswer(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	})
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	overlay, overlayAt := listenTestEnclaveResolver(t, overlayWorld.resolver, loopback.Addr())
	defer overlay.Close()

	world := newTestEnclaveResolverWorld(t, "")
	world.stateLock.Lock()
	world.private = &EnclaveResolverPrivate{Resolver: overlayAt, Zones: []string{"net.example", "80.100.in-addr.arpa"}}
	world.stateLock.Unlock()
	service, at := listenTestEnclaveResolver(t, world.resolver, loopback.Addr())
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	for _, network := range []string{"udp", "tcp"} {
		message, addrs := askTestEnclaveResolver(t, network, at, "desk.net.example.")
		if message.RCode != dnsmessage.RCodeSuccess || !slices.Equal(addrs, want) {
			t.Fatalf("over %s a private name was answered %v %v", network, message.RCode, addrs)
		}
		if message, _ := askTestEnclaveResolver(t, network, at, "www.shop.example."); message.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("over %s a public name was answered %v", network, message.RCode)
		}
	}
	if !slices.Equal(overlayWorld.looked(), []string{"desk.net.example", "desk.net.example"}) || len(world.looked()) != 0 {
		t.Fatalf("the overlay was asked %v, the public %v", overlayWorld.looked(), world.looked())
	}
	service.Close()
	awaitTestEnclaveResolver(t, service.Done, "a closed service still answers")

	// an asker that is not the container: its connection closes with no answer
	other, otherAt := listenTestEnclaveResolver(t, world.resolver, netip.MustParseAddr("192.0.2.77"))
	defer other.Close()
	connection, err := net.Dial("tcp", otherAt.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(testEnclaveResolverTimeout))
	_ = writeEnclaveResolverTcp(connection, testEnclaveResolverQuestion(t, "desk.net.example.", dnsmessage.TypeA, 0))
	if answer, err := readEnclaveResolverTcp(connection, enclaveResolverTcpByteCount); err == nil {
		t.Fatalf("another asker was answered %x", answer)
	}
}

// A listener that hands out the connections a test gives it, and a packet socket nothing arrives on, both open until
// Close. No socket of the machine's is waited for, so a test's own clock runs.
type testEnclaveResolverListener struct {
	accepted  chan net.Conn
	closeOnce sync.Once
	closed    chan struct{}
}

// The next connection handed in, or the listener's close.
func (self *testEnclaveResolverListener) Accept() (net.Conn, error) {
	select {
	case connection := <-self.accepted:
		return connection, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

// Lets a waiting accept go.
func (self *testEnclaveResolverListener) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

// The resolver's synthetic address.
func (self *testEnclaveResolverListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53}
}

// The packet socket of a testEnclaveResolverListener.
type testEnclaveResolverPackets struct {
	net.PacketConn
	*testEnclaveResolverListener
}

// Reads no packet, and ends with the listener.
func (self *testEnclaveResolverPackets) ReadFrom([]byte) (int, net.Addr, error) {
	<-self.closed
	return 0, nil, net.ErrClosed
}

// Closes the listener whose packets these are.
func (self *testEnclaveResolverPackets) Close() error {
	return self.testEnclaveResolverListener.Close()
}

// A connection from address, with no buffer: a write stands until it is read.
type testEnclaveResolverConn struct {
	net.Conn
	address   netip.AddrPort
	closeOnce sync.Once
	closed    chan struct{}
}

// Closes the connection, and says so once.
func (self *testEnclaveResolverConn) Close() error {
	defer self.closeOnce.Do(func() { close(self.closed) })
	return self.Conn.Close()
}

// The client the connection came from.
func (self *testEnclaveResolverConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(self.address)
}

// The container gets the overlay's answer to its own question alone: over UDP another question's and a question that comes
// back are waited past, over TCP another's is a server failure, as is an overlay that isn't reached.
func TestEnclaveResolverPassesOnNoOtherQuestionsAnswer(t *testing.T) {
	world := newTestEnclaveResolverWorld(t, WebFetchEnclaveModeAuto)
	world.stateLock.Lock()
	world.private = &EnclaveResolverPrivate{Resolver: netip.MustParseAddrPort("192.0.2.53:53"), Zones: []string{"net.example"}}
	world.stateLock.Unlock()
	message := testEnclaveResolverQuestion(t, "desk.net.example.", dnsmessage.TypeA, 0)
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("desk.net.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	answer := func(id uint16, addr string) []byte {
		reply := &enclaveResolverReply{header: dnsmessage.Header{ID: id, Response: true}, question: &question, limit: enclaveResolverTcpByteCount}
		return reply.pack(dnsmessage.RCodeSuccess, []netip.Addr{netip.MustParseAddr(addr)}, DefaultEnclaveResolverSettings().AnswerTtl)
	}
	reached := true
	overlays := sync.WaitGroup{}
	defer overlays.Wait()
	world.resolver.args.Dial = func(ctx context.Context, network string, address string) (net.Conn, error) {
		if !reached {
			return nil, errors.New("no way to the overlay")
		}
		near, far := net.Pipe()
		overlays.Go(func() {
			defer far.Close()
			if network == "tcp" {
				if asked, err := readEnclaveResolverTcp(far, enclaveResolverTcpByteCount); err != nil || !slices.Equal(asked, message) {
					t.Errorf("the overlay was asked %x over TCP: %v", asked, err)
				}
				_ = writeEnclaveResolverTcp(far, answer(4712, "192.0.2.66"))
				return
			}
			asked := make([]byte, enclaveResolverTcpByteCount)
			if count, err := far.Read(asked); err != nil || !slices.Equal(asked[:count], message) {
				t.Errorf("the overlay was asked %x over UDP: %v", asked[:count], err)
			}
			for _, datagram := range [][]byte{answer(4712, "192.0.2.66"), message, {0x12}, answer(4711, "192.0.2.10")} {
				if _, err := far.Write(datagram); err != nil {
					t.Errorf("the resolver stopped before its answer: %v", err)
				}
			}
		})
		return near, nil
	}
	if reply, addrs := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), message, true)); reply.RCode != dnsmessage.RCodeSuccess ||
		!slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) {
		t.Errorf("over UDP the container was answered %v %v", reply.RCode, addrs)
	}
	if reply, addrs := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), message, false)); reply.RCode != dnsmessage.RCodeServerFailure || len(addrs) != 0 {
		t.Errorf("over TCP the container was answered %v %v", reply.RCode, addrs)
	}
	reached = false
	if reply, addrs := testEnclaveResolverAnswer(t, world.resolver.Answer(t.Context(), message, true)); reply.RCode != dnsmessage.RCodeServerFailure || len(addrs) != 0 {
		t.Errorf("with no way to the overlay the container was answered %v %v", reply.RCode, addrs)
	}
	if len(world.looked()) != 0 {
		t.Errorf("a private name was looked up in public: %v", world.looked())
	}
}

// An asker that does not read its answer is let go once the answer waited as long as a question may, and the place it
// had goes to the next asker.
func TestEnclaveResolverLetsGoOfAnAskerThatDoesNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestEnclaveResolverWorld(t, "")
		world.resolver.settings.ConnectionMaxCount = 1
		world.resolver.settings.ConnectionTimeout = testEnclaveResolverTimeout / 10
		container := netip.MustParseAddrPort("192.0.2.77:4000")
		listener := &testEnclaveResolverListener{accepted: make(chan net.Conn), closed: make(chan struct{})}
		service := world.resolver.serve(&testEnclaveResolverPackets{testEnclaveResolverListener: listener}, listener, container.Addr())
		defer service.Close()
		ask := func() (net.Conn, <-chan struct{}) {
			asker, answerer := net.Pipe()
			accepted := &testEnclaveResolverConn{Conn: answerer, address: container, closed: make(chan struct{})}
			listener.accepted <- accepted
			if err := writeEnclaveResolverTcp(asker, testEnclaveResolverQuestion(t, "www.shop.example.", dnsmessage.TypeA, 0)); err != nil {
				t.Fatalf("a question was not taken: %v", err)
			}
			return asker, accepted.closed
		}

		unread, letGo := ask()
		defer unread.Close()
		awaitTestEnclaveResolver(t, letGo, "an asker that left its answer unread still has its connection")
		synctest.Wait()
		next, _ := ask()
		defer next.Close()
		answer, err := readEnclaveResolverTcp(next, enclaveResolverTcpByteCount)
		if err != nil {
			t.Fatal(err)
		}
		if message, _ := testEnclaveResolverAnswer(t, answer); message.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("the next asker was answered %v", message.RCode)
		}
	})
}

// Listens for client on a loopback port of its own. The system gives a port that is free for packets, which a listener of
// another program may still hold for connections: then another port is asked for, a few times over.
func listenTestEnclaveResolver(t *testing.T, resolver *EnclaveResolver, client netip.Addr) (*EnclaveResolverService, netip.AddrPort) {
	t.Helper()
	for left := 32; ; left -= 1 {
		packets, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		connections, err := net.Listen("tcp", packets.LocalAddr().String())
		if err == nil {
			return resolver.serve(packets, connections, client), netip.MustParseAddrPort(packets.LocalAddr().String())
		}
		packets.Close()
		if !errors.Is(err, syscall.EADDRINUSE) || left == 0 {
			t.Fatal(err)
		}
	}
}

// The answer at resolver to a question of name's address, over network.
func askTestEnclaveResolver(t *testing.T, network string, resolver netip.AddrPort, name string) (*dnsmessage.Message, []netip.Addr) {
	t.Helper()
	connection, err := net.Dial(network, resolver.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(testEnclaveResolverTimeout))
	question := testEnclaveResolverQuestion(t, name, dnsmessage.TypeA, 0)
	if network == "tcp" {
		if err := writeEnclaveResolverTcp(connection, question); err != nil {
			t.Fatal(err)
		}
		answer, err := readEnclaveResolverTcp(connection, enclaveResolverTcpByteCount)
		if err != nil {
			t.Fatal(err)
		}
		return testEnclaveResolverAnswer(t, answer)
	}
	if _, err := connection.Write(question); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 4096)
	count, err := connection.Read(answer)
	if err != nil {
		t.Fatal(err)
	}
	return testEnclaveResolverAnswer(t, answer[:count])
}
