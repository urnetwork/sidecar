//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// What an open, a close and a change of the config do to each other on one listener (§9.6's steps 6 and 7, §9.9's Drain
// and Close), each order held by a seam of the open rather than by time: an open whose dialer the config stops allowing
// while it is admitted is denied; an open that joins the accept queue after a close emptied it is answered retry, so no
// dialer holds a stream nobody will ever take; an open admitted while a close resets the streams it found is reset with
// them; and a listen whose grant took longer than its generation is on the dispatcher of the one that stands. The
// platform listener's opens and closes are held to the same.

package sidecar

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"regexp"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A listener's side of a stream that runs onReset inside its first reset, where an open racing the close comes in.
type testListenResetStream struct {
	*socketPipeEnd
	once    sync.Once
	onReset func()
}

// Has the other open come in at the first reset, then resets.
func (self *testListenResetStream) Reset(code protocol.StreamResetCode) error {
	self.once.Do(self.onReset)
	return self.socketPipeEnd.Reset(code)
}

// A policy that runs second at its second judgment of an inbound open: the one made once the stream is in the count.
type testListenSecondReadPolicy struct {
	*testSocketPolicy
	second func()

	readLock sync.Mutex
	reads    int
}

// Runs second at the second judgment, then judges.
func (self *testListenSecondReadPolicy) AllowInbound(inbound *AclInbound, now time.Time) AclDecision {
	reads := func() int {
		self.readLock.Lock()
		defer self.readLock.Unlock()
		self.reads += 1
		return self.reads
	}()
	if reads == 2 {
		self.second()
	}
	return self.testSocketPolicy.AllowInbound(inbound, now)
}

// The code the far end of a stream was reset with, waited for with the test's bound.
func testListenAwaitReset(t *testing.T, end *socketPipeEnd, what string) protocol.StreamResetCode {
	t.Helper()
	codes := make(chan protocol.StreamResetCode, 1)
	go func() { codes <- testClockCheckResetCode(end) }()
	return testSocketAwait(t, codes, what)
}

// The config stops allowing the dialer once the ticket's checks have passed and before the stream is in the listener's
// count. The change's own look at the open streams came too early to see this one and no later one is due, so the open
// itself must read the config again: denied, with nothing counted and nothing to take.
func TestSocketListenRefusesADialerRevokedDuringItsOpen(t *testing.T) {
	fixture := newTestListenFixture(t)
	listener := fixture.listen(t, "db/primary", nil)
	defer listener.Close()
	request := fixture.request(fixture.ticket(t, listener, nil))
	_, listenerEnd := newSocketStreamPipe(1024)
	err := listener.acceptStream(t.Context(), fixture.generation, request, func() socketStream {
		fixture.policy.set(func(policy *testSocketPolicy) { policy.inbound = map[Id]bool{} })
		fixture.component.PolicyChanged()
		return listenerEnd
	}, nil)
	if code := testRejectCode(err); code != protocol.StreamRejectCode_SR_DENIED {
		t.Errorf("an open whose dialer was revoked under it: %v", err)
	}
	if inflight, queued := listener.inflightCount(), testListenerQueued(listener); inflight != 0 || queued != 0 {
		t.Errorf("%d in flight and %d to take after the refusal", inflight, queued)
	}
}

// A close that empties the accept queue just before an admitted conn joins it: nobody will take that conn, so its dialer
// is answered retry and goes to its next ticket, where it would have waited on a stream with no end.
func TestSocketListenAnswersRetryToAnOpenACloseOvertakes(t *testing.T) {
	fixture := newTestListenFixture(t)
	listener := fixture.listen(t, "db/primary", nil)
	request := fixture.request(fixture.ticket(t, listener, nil))
	fixture.component.SetPolicy(&testListenSecondReadPolicy{testSocketPolicy: fixture.policy, second: func() { listener.Close() }})
	if _, err := fixture.open(listener, request); testRejectCode(err) != protocol.StreamRejectCode_SR_RETRY {
		t.Errorf("an open its listener's close overtook: %v", err)
	}
	if inflight, queued := listener.inflightCount(), testListenerQueued(listener); inflight != 0 || queued != 0 {
		t.Errorf("%d in flight and %d to take on a closed listener", inflight, queued)
	}
}

// A stream admitted and taken while a close resets the ones it found is reset too, with the close's own code: a drain
// whose time ran out, and a lease the service ended.
func TestSocketListenResetsAStreamAdmittedDuringItsClose(t *testing.T) {
	for _, c := range []struct {
		name  string
		close func(listener *SocketListener)
		want  protocol.StreamResetCode
	}{
		{name: "a drain whose time ran out", want: protocol.StreamResetCode_RST_DRAINING, close: func(listener *SocketListener) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			listener.Drain(ctx)
		}},
		{name: "a lease the service ended", want: protocol.StreamResetCode_RST_REVOKED, close: func(listener *SocketListener) {
			listener.ended(SocketRegistrationStatusRevoked)
		}},
	} {
		fixture := newTestListenFixture(t)
		listener := fixture.listen(t, "db/primary", nil)
		first := fixture.request(fixture.ticket(t, listener, nil))
		second := fixture.request(fixture.ticket(t, listener, nil))
		type open struct {
			end *socketPipeEnd
			err error
		}
		later := make(chan open, 1)
		firstEnd, listenerEnd := newSocketStreamPipe(1024)
		stream := &testListenResetStream{socketPipeEnd: listenerEnd, onReset: func() {
			end, err := fixture.open(listener, second)
			if err == nil {
				// taken, so the close's own look at the queue does not meet it
				_, err = listener.AcceptSocket(context.Background())
			}
			later <- open{end: end, err: err}
		}}
		if err := listener.acceptStream(t.Context(), fixture.generation, first, func() socketStream { return stream }, nil); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := listener.AcceptSocket(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		c.close(listener)
		if code := testListenAwaitReset(t, firstEnd, "the first stream's reset"); code != c.want {
			t.Errorf("%s: the stream that was open: %v", c.name, code)
		}
		opened := testSocketAwait(t, later, "the open during the reset")
		if opened.err != nil {
			t.Fatalf("%s: the open during the reset: %v", c.name, opened.err)
		}
		if code := testListenAwaitReset(t, opened.end, "the reset of the stream admitted during the close"); code != c.want {
			t.Errorf("%s: the stream admitted meanwhile: %v", c.name, code)
		}
	}
}

// Authorize may wait for a person past the generation the listen began on. The listener then takes its target on the
// generation that stands once the grant is given: on the ended one alone, every ticket for the name would be answered
// retry until the next reconnect.
func TestSocketListenTakesItsTargetOnTheGenerationThatStands(t *testing.T) {
	fixture := newTestListenFixture(t)
	fixture.component.listenAction = func(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
		return &SidecarAction{Kind: SidecarActionListen, Canonical: []byte(name), Risk: SidecarRiskNormal}, nil
	}
	next := &socketGeneration{
		ctx:         t.Context(),
		seq:         fixture.generation.seq + 1,
		subprotocol: newTestSubprotocol(t, nil).subprotocol,
		identity:    fixture.generation.identity,
	}
	fixture.generation.authorize = func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
		// a reconnect while the approval is pending
		fixture.component.stateLock.Lock()
		defer fixture.component.stateLock.Unlock()
		fixture.component.generation = next
		return nil
	}
	listener := fixture.listen(t, "tls/443/blog", nil)
	defer listener.Close()
	remove, err := next.subprotocol.Listen(listener.target, func(ctx context.Context, incoming *StreamIncoming) error { return nil })
	if err == nil {
		remove()
		t.Error("the listener is not on the dispatcher of the generation that stands")
	}
}

// A closed listener holds nothing of its generation, which can last for days: on the code before, a goroutine of each
// waited for the generation's end, and kept the listener with it (WASM-16).
func TestSocketListenCloseLeavesNoGoroutineOnItsGeneration(t *testing.T) {
	fixture := newTestListenFixture(t)
	fixture.generation.subprotocol = newTestSubprotocol(t, nil).subprotocol
	waiting := func() string {
		profile := &strings.Builder{}
		if err := pprof.Lookup("goroutine").WriteTo(profile, 1); err != nil {
			t.Fatal(err)
		}
		for stack := range strings.SplitSeq(profile.String(), "\n\n") {
			if strings.Contains(stack, `"listens":"here"`) {
				return stack
			}
		}
		return ""
	}
	var listener *SocketListener
	pprof.Do(t.Context(), pprof.Labels("listens", "here"), func(ctx context.Context) {
		listener = fixture.listen(t, "db/primary", nil)
	})
	if waiting() == "" {
		t.Fatal("no goroutine waits for the end of the listener's generation")
	}
	listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), testSocketAwaitTimeout)
	defer cancel()
	for stack := waiting(); stack != ""; stack = waiting() {
		select {
		case <-ctx.Done():
			t.Fatalf("the closed listener left\n%s", stack)
		case <-time.After(time.Millisecond):
		}
	}
}

// A platform listener of one edge client in urnetwork-edge on ur/smtpedge, its lease taken by a scripted service.
type testPlatformListenFixture struct {
	clock     *testArmedClock
	edge      Id
	clientId  Id
	dialerId  Id
	listener  *SocketPlatformListener
	ticketSeq int
	// the service's answers so far
	answered atomic.Int32
}

// The fixture with no listener yet, and what makes one: the service answers each registration with the next of
// answers, and with the last from then on.
func newTestPlatformListenArgs(t *testing.T, answers ...SocketRegistrationStatus) (*testPlatformListenFixture, *SocketPlatformListenerArgs) {
	t.Helper()
	fixture := &testPlatformListenFixture{
		clock:    newTestArmedClock(),
		edge:     testSocketId("urnetwork-edge"),
		clientId: testSocketId("edge client"),
		dialerId: testSocketId("dialer client"),
	}
	transport := &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		args := &SocketRegistrationsArgs{}
		if err := json.Unmarshal(body, args); err != nil {
			return nil, err
		}
		statuses := make([]SocketRegistrationStatus, len(args.Registrations))
		for i := range statuses {
			statuses[i] = answers[min(int(fixture.answered.Load()), len(answers)-1)]
		}
		urnetworkEdge := connect.Id(fixture.edge)
		defer fixture.answered.Add(1)
		answer, err := json.Marshal(&SocketRegistrationsResult{
			Statuses:         statuses,
			SetVersion:       args.SetVersion,
			ServerTimeMillis: uint64(testSocketNow.UnixMilli()),
			TicketKeys: []*SocketTicketKey{{
				KeyId:            testAdmissionKeyId,
				PublicKey:        testAdmissionKey.Public().(ed25519.PublicKey),
				ExpireTimeMillis: uint64(testSocketNow.Add(24 * time.Hour).UnixMilli()),
			}},
			LeaseTicketKeys: testSocketLeaseKeys(args.Registrations, statuses),
			UrnetworkEdge:   &urnetworkEdge,
		})
		if err != nil {
			return nil, err
		}
		return syntheticResponse(request, http.StatusOK, string(answer), nil), nil
	}}
	subprotocol := newTestSubprotocol(t, func(env *SubprotocolEnv) {
		env.Role = SubprotocolRoleEdge
		env.Store = nil
	}).subprotocol
	return fixture, &SocketPlatformListenerArgs{
		Name:          "ur/smtpedge",
		UrnetworkEdge: fixture.edge,
		Clients:       []*SocketEdgeClient{{ClientId: fixture.clientId, Subprotocol: subprotocol}},
		Registrations: &SocketPlatformRegistrationsArgs{
			SocketsUrl: "https://sockets.example",
			Transport:  transport,
			Bearer:     func(ctx context.Context, clientId Id) (string, error) { return "synthetic-service-token", nil },
		},
		MaxStreams: 4,
		Clock:      fixture.clock,
		Log:        NewNoopLogger(),
	}
}

// The listener with its lease taken.
func newTestPlatformListenFixture(t *testing.T) *testPlatformListenFixture {
	t.Helper()
	fixture, args := newTestPlatformListenArgs(t, SocketRegistrationStatusOk)
	listener, err := NewSocketPlatformListener(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), testSocketAwaitTimeout)
	defer cancel()
	if err := listener.AwaitRegistered(ctx); err != nil {
		t.Fatal(err)
	}
	fixture.listener = listener
	return fixture
}

// A sidecar's open with a fresh ticket for the listener's client, its grant ending at grantEnd, zero for none.
func (self *testPlatformListenFixture) request(t *testing.T, grantEnd time.Time) *socketAdmissionRequest {
	t.Helper()
	self.ticketSeq += 1
	nowMillis := uint64(self.clock.Now().UnixMilli())
	ticket := &protocol.SocketTicket{
		TicketId:         testSocketId("platform listen ticket " + string(rune('a'+self.ticketSeq))).Bytes(),
		NetworkId:        self.edge.Bytes(),
		Name:             "ur/smtpedge",
		ListenerClientId: self.clientId.Bytes(),
		ListenId:         self.listener.clients[0].admission.listenId.Bytes(),
		DialerClientId:   self.dialerId.Bytes(),
		DialerNetworkId:  testRegistrarNetworkId.Bytes(),
		IssueTimeMillis:  nowMillis,
		ExpireTimeMillis: nowMillis + 30_000,
	}
	if !grantEnd.IsZero() {
		ticket.GrantExpireTimeMillis = uint64(grantEnd.UnixMilli())
	}
	signed, err := IssueSocketTicket(testAdmissionKeyId, testAdmissionKey, testSocketLeaseKey(ticket.Name), ticket)
	if err != nil {
		t.Fatal(err)
	}
	ticketBytes, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return &socketAdmissionRequest{ticketBytes: ticketBytes, sourceId: self.dialerId, edge: true}
}

// Presents request on the listener's one client with stream as the listener's side.
func (self *testPlatformListenFixture) accept(request *socketAdmissionRequest, stream func() socketStream) error {
	return self.listener.accept(context.Background(), self.listener.clients[0], request, stream, nil)
}

// A clock that runs onAfterFunc before it arms its first function.
type testPlatformListenClock struct {
	Clock
	once        sync.Once
	onAfterFunc func()
	// how many of the armed functions were stopped
	stopped atomic.Int32
}

// Runs onAfterFunc before the first function, then arms it on the clock below.
func (self *testPlatformListenClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.once.Do(self.onAfterFunc)
	stopBelow := self.Clock.AfterFunc(timeout, function)
	return func() bool {
		self.stopped.Add(1)
		return stopBelow()
	}
}

// An open in admission as its client's lease ends is answered retry, where the end's own reset came too early to see its
// stream: the edge's client no longer holds the name, and the dialer's next ticket names one that does.
func TestSocketPlatformListenerRefusesAnOpenItsLeasesEndOvertakes(t *testing.T) {
	fixture := newTestPlatformListenFixture(t)
	dialerEnd, listenerEnd := newSocketStreamPipe(1024)
	if err := fixture.accept(fixture.request(t, time.Time{}), func() socketStream { return listenerEnd }); err != nil {
		t.Fatalf("an open while the lease stands: %v", err)
	}
	_, racingEnd := newSocketStreamPipe(1024)
	err := fixture.accept(fixture.request(t, time.Time{}), func() socketStream {
		fixture.listener.clients[0].end()
		return racingEnd
	})
	if code := testRejectCode(err); code != protocol.StreamRejectCode_SR_RETRY {
		t.Errorf("an open its lease's end overtook: %v", err)
	}
	if code := testListenAwaitReset(t, dialerEnd, "the open stream's reset"); code != protocol.StreamResetCode_RST_REVOKED {
		t.Errorf("the stream open at the lease's end: %v", code)
	}
	if count := fixture.listener.InflightCount(); count != 0 {
		t.Errorf("%d in flight once the lease ended", count)
	}
}

// A lease the service ended before the listener's target was on its client's dispatcher leaves no target there: the end
// found none to take off, and each open would be handed to a listener that listens no more.
func TestSocketPlatformListenerLeavesNoTargetWhereItsLeaseEndedFirst(t *testing.T) {
	fixture, args := newTestPlatformListenArgs(t, SocketRegistrationStatusOk, SocketRegistrationStatusRevoked)
	subprotocol := args.Clients[0].Subprotocol
	type answer struct {
		listener *SocketPlatformListener
		err      error
	}
	answered := make(chan answer, 1)
	func() {
		// the dispatcher takes no target until the end of the lease is through
		subprotocol.streams.stateLock.Lock()
		defer subprotocol.streams.stateLock.Unlock()
		go func() {
			listener, err := NewSocketPlatformListener(t.Context(), args)
			answered <- answer{listener: listener, err: err}
		}()
		awaitTestParked(t, "the target with the dispatcher held", "sync.Mutex.Lock", "sidecar.(*Subprotocol).Listen", answered)
		// the registrar at rest after its count-th answer, and no end of a lease under way
		settled := func(count int32) func() bool {
			return func() bool {
				dump := make([]byte, 4*1024*1024)
				stacks := string(dump[:runtime.Stack(dump, true)])
				registrars := strings.Count(stacks, "sidecar.(*socketRegistrar).run(")
				return count <= fixture.answered.Load() && len(testRegistrarIdle.FindAllString(stacks, -1)) == registrars && !testPlatformEnding.MatchString(stacks)
			}
		}
		awaitTestState(t, "the lease", settled(1))
		// past the next heartbeat, whatever its jitter
		fixture.clock.advance(2 * DefaultSidecarSocketSettings().HeartbeatInterval)
		awaitTestState(t, "the lease's end", settled(2))
	}()
	got := <-answered
	if got.err != nil {
		t.Fatal(got.err)
	}
	defer got.listener.Close()
	client := got.listener.clients[0]
	if ended := func() bool {
		got.listener.stateLock.Lock()
		defer got.listener.stateLock.Unlock()
		return client.ended
	}(); !ended {
		t.Fatal("CONTROL FAILED: the lease did not end")
	}
	// a name's target is taken once, so another takes it where the listener left none
	remove, err := subprotocol.Listen(args.Name, func(context.Context, *StreamIncoming) error { return nil })
	if err != nil {
		t.Fatalf("the target of a listener whose lease ended first is on the dispatcher still: %v", err)
	}
	remove()
}

// A registrar that handed on all its answers and waits for its next call, in a stack dump.
var testRegistrarIdle = regexp.MustCompile(`\[select[^\]]*\]:\n[^\n]*sidecar\.\(\*socketRegistrar\)\.run\(`)

// The end of a platform client's lease, under way or on a goroutine that has not run yet.
var testPlatformEnding = regexp.MustCompile(`sidecar\.(\(\*socketPlatformClient\)\.end\(|NewSocketPlatformListener\.\S*gowrap)`)

// A platform listener's close that empties the accept queue just before an admitted conn joins it leaves none behind:
// the open is answered retry.
func TestSocketPlatformListenerAnswersRetryToAnOpenACloseOvertakes(t *testing.T) {
	fixture := newTestPlatformListenFixture(t)
	request := fixture.request(t, fixture.clock.Now().Add(time.Hour))
	// the grant's end is armed once the stream is in the count and before it joins the queue
	clock := &testPlatformListenClock{Clock: fixture.clock, onAfterFunc: func() { fixture.listener.Close() }}
	fixture.listener.clock = clock
	_, listenerEnd := newSocketStreamPipe(1024)
	if err := fixture.accept(request, func() socketStream { return listenerEnd }); testRejectCode(err) != protocol.StreamRejectCode_SR_RETRY {
		t.Errorf("an open its listener's close overtook: %v", err)
	}
	if count, queued := fixture.listener.InflightCount(), len(fixture.listener.accepted); count != 0 || queued != 0 {
		t.Errorf("%d in flight and %d to take on a closed listener", count, queued)
	}
}

// A lease that ends once a stream is in the count and before the stream's grant's end is armed resets the stream, so
// nothing is left to stop that end: the open that armed it does.
func TestSocketPlatformListenerStopsTheGrantEndOfAStreamItsLeaseReset(t *testing.T) {
	fixture := newTestPlatformListenFixture(t)
	request := fixture.request(t, fixture.clock.Now().Add(time.Hour))
	clock := &testPlatformListenClock{Clock: fixture.clock, onAfterFunc: func() { fixture.listener.clients[0].end() }}
	fixture.listener.clock = clock
	_, listenerEnd := newSocketStreamPipe(1024)
	if err := fixture.accept(request, func() socketStream { return listenerEnd }); err != nil {
		t.Fatal(err)
	}
	if count := fixture.listener.InflightCount(); count != 0 {
		t.Fatalf("CONTROL FAILED: %d in flight once the lease ended", count)
	}
	if stopped := clock.stopped.Load(); stopped != 1 {
		t.Errorf("the grant's end was stopped %d times for a stream that was reset before it was armed", stopped)
	}
}

// A stream admitted and taken while a platform listener's drain resets the ones it found is reset with them.
func TestSocketPlatformListenerDrainResetsAStreamAdmittedDuringIt(t *testing.T) {
	fixture := newTestPlatformListenFixture(t)
	first, second := fixture.request(t, time.Time{}), fixture.request(t, time.Time{})
	laterEnd, laterListenerEnd := newSocketStreamPipe(1024)
	_, listenerEnd := newSocketStreamPipe(1024)
	stream := &testListenResetStream{socketPipeEnd: listenerEnd, onReset: func() {
		if err := fixture.accept(second, func() socketStream { return laterListenerEnd }); err != nil {
			t.Errorf("the open during the drain's reset: %v", err)
			return
		}
		if _, err := fixture.listener.AcceptSocket(context.Background()); err != nil {
			t.Errorf("taking it: %v", err)
		}
	}}
	if err := fixture.accept(first, func() socketStream { return stream }); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.listener.AcceptSocket(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fixture.listener.Drain(ctx)
	if count := fixture.listener.InflightCount(); count != 0 {
		t.Errorf("%d in flight after the drain", count)
	}
	if code := testListenAwaitReset(t, laterEnd, "the reset of the stream admitted during the drain"); code != protocol.StreamResetCode_RST_DRAINING {
		t.Errorf("the stream admitted during the drain: %v", code)
	}
}
