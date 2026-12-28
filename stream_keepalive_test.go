//go:build !sidecar_http && !js

// §22.5's PEER_TIMEOUT row on a fake clock (PROTO-M5-02): a peer silent past PingTimeout gets a Ping, and
// past PeerSilenceTimeout every stream with it resets PEER_TIMEOUT, while a peer whose Pong comes back
// keeps its streams; a peer the state revokes while streams run has them reset REVOKED, by whichever
// side's keepalive wakes first, since the revoked side reads its own revocation too; and so has one the
// state suspends, by its peer's. A silent peer gets a new
// contract asked for before its streams are given up, which brings back a pair whose contract the platform
// forgot. Each step moves a
// clock to the time a keepalive has armed its wait for, so nothing rests on a sleep, and each side runs
// on a clock of its own, so a test orders two keepalives' wakes by which clock it moves.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Waits until side's stream keepalive has armed its wait for at, failing past 10 s of real time, scaled.
func testAwaitStreamKeepaliveArmed(t *testing.T, side *testRpcSide, at time.Time) {
	t.Helper()
	guard := time.After(testScaled(10 * time.Second))
	for {
		armed, changed := side.subprotocol.streamKeepaliveArmed.Get()
		if armed.Equal(at) {
			return
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatalf("the stream keepalive armed %v, never %v", armed, at)
		}
	}
}

// Delivers nothing from one side to the other, as a partitioned relay would.
func testPartition(pair *testRpcPair, from *testRpcSide) {
	pair.stateLock.Lock()
	defer pair.stateLock.Unlock()
	pair.deliver = func(sender *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if sender == from {
			return nil
		}
		return envelope
	}
}

// A silent peer: a Ping at PingTimeout, then every stream with it reset PEER_TIMEOUT at
// PeerSilenceTimeout, before connect's 60 s exit, with nothing on the clock moved but by the test.
func TestStreamPeerTimeoutResets(t *testing.T) {
	pair, a, b := newTestStreamSides(t, nil)
	incomings := testStreamAccepting(t, a, testStreamTarget)
	first, firstAccepted := testStreamOpen(t, b, a, incomings, nil)
	_, secondAccepted := testStreamOpen(t, b, a, incomings, nil)
	defer first.Close()
	start := a.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PingTimeout))
	testPartition(pair, b)
	pings := len(testSentTypes(a))

	a.clock.Advance(a.settings.PingTimeout)
	sent := testAwaitSent(t, a, func(sent []*protocol.Envelope) bool {
		return testFirstSent(sent[pings:], protocol.MessageType_PING) != nil
	})
	if ping := testFirstSent(sent[pings:], protocol.MessageType_PING); 0 < len(ping.Body) || ping.Flags != 0 {
		t.Errorf("ping %+v", ping)
	}
	// nothing answers the Ping: a new contract is asked for each ContractRenewTimeout, and the bound stands
	asked := a.settings.PingTimeout
	for at := asked + a.settings.ContractRenewTimeout; at < a.settings.PeerSilenceTimeout; at += a.settings.ContractRenewTimeout {
		testAwaitStreamKeepaliveArmed(t, a, start.Add(at))
		a.clock.Advance(at - asked)
		asked = at
	}
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PeerSilenceTimeout))
	for _, stream := range []*SubprotocolStream{firstAccepted, secondAccepted} {
		if _, err := stream.Write([]byte("still open")); err != nil {
			t.Fatalf("reset before the silence bound: %v", err)
		}
	}

	a.clock.Advance(a.settings.PeerSilenceTimeout - asked)
	var resetErr *StreamResetError
	for _, stream := range []*SubprotocolStream{firstAccepted, secondAccepted} {
		if _, err := stream.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_PEER_TIMEOUT || !resetErr.Local {
			t.Errorf("a silent peer's stream reads %v", err)
		}
	}
	if stats := a.subprotocol.StreamStats(); stats.PeerTimeoutResetCount != 2 || stats.PingCount != 1 || stats.ContractRenewCount != 2 {
		t.Errorf("stats %+v", stats)
	}
	if 60*time.Second <= a.settings.PeerSilenceTimeout {
		t.Errorf("the silence bound %v is not before connect's 60 s exit", a.settings.PeerSilenceTimeout)
	}
	// a reader sees its reset before the keepalive takes the stream out of the table, so the table is read
	// once the wake that reset them has armed its next wait: none, with no stream left
	testAwaitStreamKeepaliveArmed(t, a, time.Time{})
	testStreamsSettled(t, a)
}

// A peer that is simply off, with a thousand streams open toward it: the asks for a new contract go by the peer and not by
// the stream, two in all, and end with its streams at the bound, however long it stays away.
func TestStreamSilenceAsksForAContractByThePeer(t *testing.T) {
	const streamCount = 1000
	pair, a, b := newTestStreamSides(t, func(settings *SidecarProtocolSettings) {
		// small windows, so that a peer's credit holds this many
		settings.StreamInitialWindowByteCount = 1024
		settings.StreamMinWindowByteCount = settings.StreamPeerCreditByteCount / (2 * streamCount)
	})
	incomings := testStreamAccepting(t, a, testStreamTarget)
	accepted := make([]*SubprotocolStream, streamCount)
	for i := range accepted {
		_, accepted[i] = testStreamOpen(t, b, a, incomings, nil)
	}
	start := a.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PingTimeout))
	testPartition(pair, b)

	at := time.Duration(0)
	for _, next := range []time.Duration{
		a.settings.PingTimeout,
		a.settings.PingTimeout + a.settings.ContractRenewTimeout,
		a.settings.PingTimeout + 2*a.settings.ContractRenewTimeout,
		a.settings.PeerSilenceTimeout,
	} {
		testAwaitStreamKeepaliveArmed(t, a, start.Add(next))
		a.clock.Advance(next - at)
		at = next
	}
	var resetErr *StreamResetError
	for i, stream := range accepted {
		if _, err := stream.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_PEER_TIMEOUT {
			t.Fatalf("stream %d with a peer that is off reads %v", i, err)
		}
	}
	// nothing more is due with it
	testAwaitStreamKeepaliveArmed(t, a, time.Time{})
	a.clock.Advance(time.Hour)
	testAwaitStreamKeepaliveArmed(t, a, time.Time{})
	if stats := a.subprotocol.StreamStats(); stats.ContractRenewCount != 2 || stats.PingCount != 1 || stats.PeerTimeoutResetCount != streamCount {
		t.Errorf("stats %+v, want 2 asks for a contract, 1 Ping and %d resets", stats, streamCount)
	}
}

// WEB-4's loss of Redis: the platform forgets the pair's open contract and drops what either side sends, until a new
// contract of the pair is made. The keepalive asks for one, and the stream runs on past the bound it was silent toward.
func TestStreamSilenceWithoutAContractEndsWithANewOne(t *testing.T) {
	pair, a, b := newTestStreamSides(t, nil)
	incomings := testStreamAccepting(t, a, testStreamTarget)
	opened, accepted := testStreamOpen(t, b, a, incomings, nil)
	start := a.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PingTimeout))
	pingDropped := make(chan struct{}, 1)
	func() {
		pair.stateLock.Lock()
		defer pair.stateLock.Unlock()
		pair.deliver = func(_ *testRpcSide, _ *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
			if envelope.Type == uint32(protocol.MessageType_PING) {
				select {
				case pingDropped <- struct{}{}:
				default:
				}
			}
			return nil
		}
	}()
	renewed := make(chan connect.Id, 1)
	func() {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		a.onRenewContract = func(peerId connect.Id) {
			func() {
				pair.stateLock.Lock()
				defer pair.stateLock.Unlock()
				pair.deliver = nil
			}()
			renewed <- peerId
		}
	}()

	a.clock.Advance(a.settings.PingTimeout)
	// the stream sender sends the Ping on its own goroutine: one it sent only after the new contract would be answered,
	// and a Pong that came after the clock's step below would put the next Ping off
	testAwait(t, pingDropped, "the Ping the platform drops")
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PingTimeout+a.settings.ContractRenewTimeout))
	if count := len(renewed); count != 0 {
		t.Fatal("a new contract was asked for before the Ping had its time")
	}
	a.clock.Advance(a.settings.ContractRenewTimeout)
	if peerId := testAwait(t, renewed, "the ask for a new contract"); peerId != b.clientId {
		t.Fatalf("a contract with %s was asked for, want %s", peerId, b.clientId)
	}

	// the peer is heard again, so the silence is over, and the next one counts from here
	if _, err := opened.Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	if got := testStreamReadFull(t, accepted, 4); string(got) != "back" {
		t.Errorf("read %q", got)
	}
	heard := a.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, heard.Add(a.settings.PingTimeout))
	before := len(testSentTypes(a))
	a.clock.Advance(a.settings.PingTimeout)
	testAwaitSent(t, a, func(sent []*protocol.Envelope) bool {
		return testFirstSent(sent[before:], protocol.MessageType_PING) != nil
	})
	testAwaitStreamKeepaliveArmed(t, a, a.clock.Now().Add(a.settings.PingTimeout))
	a.clock.Advance(a.settings.PeerSilenceTimeout - a.settings.ContractRenewTimeout - 2*a.settings.PingTimeout)
	if _, err := accepted.Write([]byte("still open")); err != nil {
		t.Fatalf("the stream past the first silence's bound: %v", err)
	}
	if stats := a.subprotocol.StreamStats(); stats.PeerTimeoutResetCount != 0 || stats.ContractRenewCount != 1 {
		t.Errorf("stats %+v", stats)
	}
	opened.Close()
	accepted.Close()
}

// What the dispatcher asks for the new contract is its own client, which has none to ask for with a peer that it never
// sent to.
func TestStreamSilenceAsksTheClientForItsNewContract(t *testing.T) {
	fixture := newTestSubprotocol(t, nil)
	peerId := connect.NewId()
	if fixture.subprotocol.renewContract(peerId) {
		t.Error("a new contract was asked for with a peer that nothing was sent to")
	}
	frame, err := connect.ToFrame(&connectprotocol.SimpleMessage{Content: "to a peer that is silent"}, connect.DefaultProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	// the message waits for a contract that nobody gives, and the client sends to the peer from then on
	ctx, cancel := context.WithCancel(t.Context())
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		fixture.client.SendWithTimeoutDetailed(frame, peerId, nil, -1, connect.Ctx(ctx))
	}()
	defer func() {
		cancel()
		fixture.client.Cancel()
		<-sent
	}()
	awaitTestState(t, "an ask for a new contract with the peer that the client sends to", func() bool {
		return fixture.subprotocol.renewContract(peerId)
	})
}

// Its twin: a peer that answers each Ping keeps its streams past PeerSilenceTimeout and beyond, a Ping
// going PingTimeout after each Pong.
func TestStreamKeepalivePongKeepsThePeer(t *testing.T) {
	_, a, b := newTestStreamSides(t, nil)
	incomings := testStreamAccepting(t, a, testStreamTarget)
	opened, accepted := testStreamOpen(t, b, a, incomings, nil)
	testAwaitStreamKeepaliveArmed(t, a, a.clock.Now().Add(a.settings.PingTimeout))
	for range 4 {
		before := len(testSentTypes(a))
		a.clock.Advance(a.settings.PingTimeout)
		testAwaitSent(t, a, func(sent []*protocol.Envelope) bool {
			return testFirstSent(sent[before:], protocol.MessageType_PING) != nil
		})
		// the Pong moves the next Ping to PingTimeout from now
		testAwaitStreamKeepaliveArmed(t, a, a.clock.Now().Add(a.settings.PingTimeout))
	}
	if _, err := accepted.Write([]byte("alive")); err != nil {
		t.Fatalf("a live peer's stream: %v", err)
	}
	if got := testStreamReadFull(t, opened, 5); string(got) != "alive" {
		t.Errorf("read %q", got)
	}
	if stats := a.subprotocol.StreamStats(); stats.PeerTimeoutResetCount != 0 || stats.PingCount != 4 {
		t.Errorf("stats %+v", stats)
	}
	opened.Close()
	accepted.Close()
}

// A peer the state revokes while its streams run has them reset REVOKED at the keepalive's next wake, at
// most PingTimeout on, and one that stays admitted while the state moves keeps them. The revoked side's
// own keepalive reads the revocation too (§5.6: a sidecar not itself admitted gets no peer), so b's first
// wait is armed before the state moves: b then adds no stream and sends no Ping, so only its clock, which
// this test never moves, could wake it, and a's wake is the one that resets. Its twin moves b's clock
// instead.
func TestStreamRevokedPeerResets(t *testing.T) {
	pair, authority, aIdentity, bIdentity := newTestAdmissionPair(t)
	a := pair.add(aIdentity, nil)
	b := pair.add(bIdentity, nil)
	incomings := testStreamAccepting(t, a, testStreamTarget)
	opened, accepted := testStreamOpen(t, b, a, incomings, nil)
	start := a.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PingTimeout))
	testAwaitStreamKeepaliveArmed(t, b, b.clock.Now().Add(b.settings.PingTimeout))
	// the state moves without touching b: its streams stand
	authority.admit(NewId(), make([]byte, 32), nil)
	a.clock.Advance(a.settings.PingTimeout)
	testAwaitStreamKeepaliveArmed(t, a, start.Add(2*a.settings.PingTimeout))
	if _, err := accepted.Write([]byte("standing")); err != nil {
		t.Fatalf("a standing peer's stream: %v", err)
	}
	if got := testStreamReadFull(t, opened, 8); string(got) != "standing" {
		t.Errorf("read %q", got)
	}
	revokedAt := authority.Pin().GetVersion() + 1
	authority.edit(bIdentity.sidecarId, func(row *bridge.SidecarRow) {
		row.RevokedAt = revokedAt
	})
	a.clock.Advance(a.settings.PingTimeout)
	var resetErr *StreamResetError
	if _, err := accepted.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED || !resetErr.Local {
		t.Errorf("a revoked peer's stream reads %v", err)
	}
	if _, err := opened.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED || resetErr.Local {
		t.Errorf("the revoked peer read %v", err)
	}
	testAwaitStreamKeepaliveArmed(t, a, time.Time{})
	testStreamsSettled(t, a)
}

// A peer the state suspends while its streams run loses them as a revoked one does, REVOKED at the keepalive's next
// wake, whichever side opened them, and opens none and is opened none until the Suspend is lifted. Its Hello stands
// all the while, and another peer's stream runs on.
func TestStreamSuspendedPeerResets(t *testing.T) {
	pair, authority, aIdentity, bIdentity := newTestAdmissionPair(t)
	otherIdentity := newTestRpcIdentity()
	authority.admit(otherIdentity.sidecarId, otherIdentity.identitySeed, nil)
	a := pair.add(aIdentity, nil)
	b := pair.add(bIdentity, nil)
	other := pair.add(otherIdentity, nil)
	atA, atB, atOther := testStreamAccepting(t, a, testStreamTarget), testStreamAccepting(t, b, testStreamTarget), testStreamAccepting(t, other, testStreamTarget)
	theirs, theirsAccepted := testStreamOpen(t, b, a, atA, nil)
	ours, oursAccepted := testStreamOpen(t, a, b, atB, nil)
	others, othersAccepted := testStreamOpen(t, a, other, atOther, nil)
	start := a.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, start.Add(a.settings.PingTimeout))

	authority.suspend(bIdentity.sidecarId, true)
	a.clock.Advance(a.settings.PingTimeout)
	var resetErr *StreamResetError
	for name, end := range map[string]struct {
		stream *SubprotocolStream
		local  bool
	}{
		"the one it opened, here": {stream: theirsAccepted, local: true}, "the one it opened, there": {stream: theirs, local: false},
		"the one opened to it, here": {stream: ours, local: true}, "the one opened to it, there": {stream: oursAccepted, local: false},
	} {
		if _, err := end.stream.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED || resetErr.Local != end.local {
			t.Errorf("a suspended peer's stream, %s, reads %v", name, err)
		}
	}
	if _, err := others.Write([]byte("standing")); err != nil {
		t.Fatalf("another peer's stream: %v", err)
	}
	if got := testStreamReadFull(t, othersAccepted, 8); string(got) != "standing" {
		t.Errorf("read %q", got)
	}

	var rejectErr *StreamRejectError
	if _, err := b.subprotocol.OpenStream(t.Context(), Id(a.clientId), &StreamOpenRequest{Target: testStreamTarget}); !errors.As(err, &rejectErr) || rejectErr.Code != protocol.StreamRejectCode_SR_DENIED {
		t.Errorf("a suspended peer opened a stream: %v", err)
	}
	var openErr *SubprotocolError
	if _, err := a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: testStreamTarget}); !errors.As(err, &openErr) || openErr.Code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Errorf("a suspended peer was opened a stream: %v", err)
	}
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Errorf("a suspended peer's Hello: %v", err)
	}
	authority.suspend(bIdentity.sidecarId, false)
	again, againAccepted := testStreamOpen(t, b, a, atA, nil)
	if _, err := again.Write([]byte("lifted")); err != nil {
		t.Fatal(err)
	}
	if got := testStreamReadFull(t, againAccepted, 6); string(got) != "lifted" {
		t.Errorf("read %q", got)
	}
}

// Its twin, in the order load can give: the revoked side's own keepalive reads its revocation first, at
// its next wake at most PingTimeout on, and resets its streams REVOKED itself, its peer reading that reset
// from the wire; while the state moves without touching it, that wake keeps them. a's first wait is armed
// before the state moves, and a then adds no stream and sends no Ping, so only its clock, which this test
// never moves, could wake it, and b's wake is the one that resets.
func TestStreamRevokedSideResetsItsOwnStreams(t *testing.T) {
	pair, authority, aIdentity, bIdentity := newTestAdmissionPair(t)
	a := pair.add(aIdentity, nil)
	b := pair.add(bIdentity, nil)
	incomings := testStreamAccepting(t, a, testStreamTarget)
	opened, accepted := testStreamOpen(t, b, a, incomings, nil)
	start := b.clock.Now()
	testAwaitStreamKeepaliveArmed(t, a, a.clock.Now().Add(a.settings.PingTimeout))
	testAwaitStreamKeepaliveArmed(t, b, start.Add(b.settings.PingTimeout))
	// the state moves without touching b: at its wake b reads itself and a still admitted
	authority.admit(NewId(), make([]byte, 32), nil)
	b.clock.Advance(b.settings.PingTimeout)
	testAwaitStreamKeepaliveArmed(t, b, start.Add(2*b.settings.PingTimeout))
	if _, err := opened.Write([]byte("standing")); err != nil {
		t.Fatalf("a standing side's stream: %v", err)
	}
	if got := testStreamReadFull(t, accepted, 8); string(got) != "standing" {
		t.Errorf("read %q", got)
	}
	revokedAt := authority.Pin().GetVersion() + 1
	authority.edit(bIdentity.sidecarId, func(row *bridge.SidecarRow) {
		row.RevokedAt = revokedAt
	})
	b.clock.Advance(b.settings.PingTimeout)
	var resetErr *StreamResetError
	if _, err := opened.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED || !resetErr.Local {
		t.Errorf("the revoked side's own stream reads %v", err)
	}
	if _, err := accepted.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED || resetErr.Local {
		t.Errorf("its peer read %v", err)
	}
	if stats := b.subprotocol.StreamStats(); stats.LocalResetCount != 1 || stats.PingCount != 1 {
		t.Errorf("stats %+v", stats)
	}
	testAwaitStreamKeepaliveArmed(t, b, time.Time{})
	testStreamsSettled(t, b)
}

// A peer let go with streams open reaches the store's pre-admission target over a restricted session, and the keepalive's
// next wake, which that very open brings on, resets the streams of the session that ended and leaves the new one, which
// it goes on pinging: a device that was on as its store let it go could not read there that it was let go
// (TestE2eUserHome6OlderThanTheLaptopRead).
func TestStreamRevokedPeerKeepsItsRestrictedStream(t *testing.T) {
	_, authority, a, b := newTestRestrictedPair(t, true)
	authority.admit(a.sidecarId, a.identitySeed, nil)
	_, accepted := testStreamOpen(t, a, b, testStreamAccepting(t, b, testStreamTarget), nil)
	if accepted.identity == nil || accepted.identity.Restricted || !accepted.admitted() {
		t.Fatalf("the first stream's peer: %+v", accepted.identity)
	}
	open := make(chan *StreamIncoming, 4)
	const openTarget = "examplenet:evs/store"
	if _, err := b.subprotocol.Listen(openTarget, func(ctx context.Context, incoming *StreamIncoming) error {
		open <- incoming
		return nil
	}, StreamListenOptions{AcceptsRestricted: true}); err != nil {
		t.Fatal(err)
	}
	// b's first wait is armed before the state moves: a first pass that came late would reset the old stream by itself,
	// with no new one there to leave
	testAwaitStreamKeepaliveArmed(t, b, b.clock.Now().Add(b.settings.PingTimeout))
	revokedAt := authority.Pin().GetVersion() + 1
	authority.edit(a.sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = revokedAt })

	stream, err := a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: openTarget, Restricted: true})
	if err != nil {
		t.Fatalf("the store of the peer that let it go: %v", err)
	}
	incoming := testAwait(t, open, "the store's accept")
	var resetErr *StreamResetError
	if _, err := accepted.Read(make([]byte, 8)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED || !resetErr.Local {
		t.Errorf("the stream of the session that ended reads %v", err)
	}
	// a wake after the one that reset it: the peer still has a stream, so it is pinged
	before := len(testSentTypes(b))
	b.clock.Advance(b.settings.PingTimeout)
	testAwaitSent(t, b, func(sent []*protocol.Envelope) bool {
		return testFirstSent(sent[before:], protocol.MessageType_PING) != nil
	})
	if _, err := incoming.Stream.Write([]byte("let go")); err != nil {
		t.Fatalf("the restricted stream: %v", err)
	}
	if got := testStreamReadFull(t, stream, 6); string(got) != "let go" {
		t.Errorf("read %q", got)
	}
	stream.Close()
	incoming.Stream.Close()
}
