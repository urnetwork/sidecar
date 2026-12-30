//go:build !sidecar_http && !js

// D-PROTO-25's restricted session (rpc_restricted.go): a peer whose admission does not stand is refused
// with the predicate off and held to a restricted session with it on; a joiner with no state holds one; the
// first-use pin refuses a changed key; step 5b refuses every type off its list, inbound and outbound, and
// opens only opted-in targets; a restricted peer is never a witness; and the ordinary pin replaces the
// first-use one once the peer's admission verifies.

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Turns restricted sessions on at each side, before any traffic reaches it, answering the switch, which a
// test may turn off again.
func testRestrictedOn(sides ...*testRpcSide) *atomic.Bool {
	on := &atomic.Bool{}
	on.Store(true)
	for _, side := range sides {
		side.subprotocol.restrictedSessions = on.Load
	}
	return on
}

// A pair whose shared state admits b alone; a sees both admitted in its own view. Answers a and b, with
// restricted sessions on at both when on.
func newTestRestrictedPair(t *testing.T, on bool) (*testRpcPair, *testAdmissionAuthority, *testRpcSide, *testRpcSide) {
	pair := newTestRpcPair(t)
	pair.authority = newTestAdmissionAuthority()
	aIdentity := newTestRpcIdentity()
	bIdentity := newTestRpcIdentity()
	pair.authority.admit(bIdentity.sidecarId, bIdentity.identitySeed, nil)
	b := pair.add(bIdentity, nil)
	a := pair.addViewing(aIdentity, newTestAdmissionView(aIdentity, bIdentity))
	if on {
		testRestrictedOn(a, b)
	}
	return pair, pair.authority, a, b
}

func TestRestrictedVersusRefusedWithThePredicateOff(t *testing.T) {
	_, _, a, b := newTestRestrictedPair(t, false)
	err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("predicate off: %v", err)
	}
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatalf("predicate off: the gate opened")
	}

	_, _, a, b = newTestRestrictedPair(t, true)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatalf("predicate on: %v", err)
	}
	peer, ok := b.subprotocol.PeerIdentity(Id(a.clientId))
	if !ok || !peer.Restricted || peer.Admission != nil {
		t.Fatalf("b's view of a: %+v", peer)
	}
	// a's own view admits b: an ordinary session that way
	peer, ok = a.subprotocol.PeerIdentity(Id(b.clientId))
	if !ok || peer.Restricted || peer.Admission == nil {
		t.Fatalf("a's view of b: %+v", peer)
	}
}

func TestRestrictedNoStateJoiner(t *testing.T) {
	pair := newTestRpcPair(t)
	pair.authority = newTestAdmissionAuthority()
	aIdentity := newTestRpcIdentity()
	bIdentity := newTestRpcIdentity()
	pair.authority.admit(bIdentity.sidecarId, bIdentity.identitySeed, nil)
	b := pair.add(bIdentity, nil)
	empty := newTestAdmissionAuthority()
	empty.detach()
	a := pair.addViewing(aIdentity, empty)

	// with the predicate off a joiner with no state sends no Hello at all
	err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Fatalf("predicate off: %v", err)
	}
	testRestrictedOn(a, b)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from, to *testRpcSide
	}{{from: a, to: b}, {from: b, to: a}} {
		peer, ok := c.from.subprotocol.PeerIdentity(Id(c.to.clientId))
		if !ok || !peer.Restricted {
			t.Errorf("%s's view: %+v", c.from.sidecarId, peer)
		}
	}
	if _, err := b.store.Open(restrictedPinName(a.sidecarId)); err != nil {
		t.Errorf("b holds no first-use pin for a: %v", err)
	}
}

func TestRestrictedFirstUsePinRefusesAChangedKey(t *testing.T) {
	pair, _, a, b := newTestRestrictedPair(t, true)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	// the same sidecar_id under another identity key, on a new client
	impostorIdentity := newTestRpcIdentity()
	impostorIdentity.sidecarId = a.sidecarId
	impostor := pair.addViewing(impostorIdentity, newTestAdmissionView(impostorIdentity))
	testRestrictedOn(impostor)
	err := impostor.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("a changed key: %v", err)
	}
	select {
	case event := <-b.events:
		if event.Kind != SidecarEventKeyChanged || event.SidecarId == nil || *event.SidecarId != a.sidecarId {
			t.Errorf("event %+v", event)
		}
	default:
		t.Errorf("no key_changed")
	}
	if b.subprotocol.peerVerified(impostor.clientId) {
		t.Errorf("the impostor's gate opened")
	}
}

// Step 5b's list over every type the wire names, each way a frame can come.
func TestRestrictedAdmitsOnlyItsList(t *testing.T) {
	passes := map[protocol.MessageType]bool{
		protocol.MessageType_HELLO:       true,
		protocol.MessageType_PING:        true,
		protocol.MessageType_LISTENERS:   true,
		protocol.MessageType_STREAM_OPEN: true,
		// their handlers say whom they answer: TestTheGuestAnswersItsMakerAlone, TestARestrictedPeerReadsNoDevicesStore
		protocol.MessageType_ENCLAVE_STORE_LOOK: true,
		protocol.MessageType_ENCLAVE_STORE_OPEN: true,
	}
	for number := range protocol.MessageType_name {
		messageType := uint32(number)
		if got := restrictedAdmits(messageType, EnvelopeFlagResponse); got != restrictedPass {
			t.Errorf("%s response: %d", protocol.MessageType(number), got)
		}
		want := restrictedRefuse
		switch {
		case passes[protocol.MessageType(number)]:
			want = restrictedPass
		case streamMessageType(messageType):
			want = restrictedRejectStream
		}
		if got := restrictedAdmits(messageType, 0); got != want {
			t.Errorf("%s request: %d, want %d", protocol.MessageType(number), got, want)
		}
		if want == restrictedRefuse {
			if got := restrictedAdmits(messageType, EnvelopeFlagNoReply); got != restrictedDrop {
				t.Errorf("%s no-reply: %d", protocol.MessageType(number), got)
			}
		}
	}
}

// End to end: a restricted peer's call answers PERMISSION_DENIED and its Ping passes; this side's own call
// to it is refused before it goes; an open reaches only an opted-in target.
func TestRestrictedRefusesCallsAndOpensOffItsList(t *testing.T) {
	_, _, a, b := newTestRestrictedPair(t, true)
	handled := make(chan struct{}, 4)
	for _, messageType := range []protocol.MessageType{protocol.MessageType_HEAD_CHECK, protocol.MessageType_LISTENERS} {
		if _, err := b.subprotocol.Handle(messageType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
			handled <- struct{}{}
			return nil, nil
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	_, err := a.subprotocol.Call(t.Context(), Id(b.clientId), protocol.MessageType_HEAD_CHECK, nil, nil)
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Fatalf("HEADCHECK from a restricted peer: %v", err)
	}
	if _, err := a.subprotocol.Call(t.Context(), Id(b.clientId), protocol.MessageType_LISTENERS, nil, nil); err != nil {
		t.Fatalf("LISTENERS: %v", err)
	}
	testAwait(t, handled, "LISTENERS handled")
	select {
	case <-handled:
		t.Fatalf("a refused call ran")
	default:
	}
	if b.subprotocol.stats.restrictedRefusedCount.Load() == 0 {
		t.Errorf("nothing counted refused")
	}
	// outbound, held the same way
	_, err = b.subprotocol.Call(t.Context(), Id(a.clientId), protocol.MessageType_HEAD_CHECK, nil, nil)
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Fatalf("HEADCHECK to a restricted peer: %v", err)
	}
	_, err = b.subprotocol.OpenStream(t.Context(), Id(a.clientId), &StreamOpenRequest{Target: testStreamTarget})
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Fatalf("an open to a restricted peer: %v", err)
	}

	// a target nothing listens on answers as one that did not opt in, never RETRY, so the answer tells a restricted
	// peer nothing of what b listens on
	_, err = a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: "examplenet:unlistened"})
	var unlistened *StreamRejectError
	if !errors.As(err, &unlistened) || unlistened.Code != protocol.StreamRejectCode_SR_INVALID {
		t.Fatalf("an open of a target nothing listens on: %v", err)
	}

	closed := testStreamAccepting(t, b, testStreamTarget)
	open := make(chan *StreamIncoming, 4)
	const openTarget = "examplenet:evs/store"
	if _, err := b.subprotocol.Listen(openTarget, func(ctx context.Context, incoming *StreamIncoming) error {
		open <- incoming
		return nil
	}, StreamListenOptions{AcceptsRestricted: true}); err != nil {
		t.Fatal(err)
	}
	_, err = a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: testStreamTarget})
	var reject *StreamRejectError
	if !errors.As(err, &reject) || reject.Code != protocol.StreamRejectCode_SR_INVALID {
		t.Fatalf("an open of a target that did not opt in: %v", err)
	}
	select {
	case <-closed:
		t.Fatalf("the closed target accepted")
	default:
	}
	stream, err := a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: openTarget})
	if err != nil {
		t.Fatalf("an opted-in target: %v", err)
	}
	incoming := testAwait(t, open, "the opted-in accept")
	if incoming.Peer == nil || !incoming.Peer.Restricted {
		t.Errorf("incoming peer %+v", incoming.Peer)
	}
	stream.Close()
	incoming.Stream.Close()
}

// A peer let go while its session stood still reaches the pre-admission target: b's gate closed under a Hello that a's
// own view keeps standing, so a's open runs a fresh one and holds a restricted session. An open of any other target
// stays refused, with no Hello of its own.
func TestRestrictedReachesTheStoreOfAPeerThatLetItGo(t *testing.T) {
	_, authority, a, b := newTestRestrictedPair(t, true)
	authority.admit(a.sidecarId, a.identitySeed, nil)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if peer, ok := b.subprotocol.PeerIdentity(Id(a.clientId)); !ok || peer.Restricted {
		t.Fatalf("b's view of a while it admits it: %+v", peer)
	}
	open := make(chan *StreamIncoming, 4)
	const openTarget = "examplenet:evs/store"
	if _, err := b.subprotocol.Listen(openTarget, func(ctx context.Context, incoming *StreamIncoming) error {
		open <- incoming
		return nil
	}, StreamListenOptions{AcceptsRestricted: true}); err != nil {
		t.Fatal(err)
	}
	authority.edit(a.sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = 1 })
	if b.subprotocol.peerAdmissionStands(a.clientId) {
		t.Fatal("b's gate stays open for a peer its state let go")
	}
	serial := a.subprotocol.standingHelloSerial(b.clientId)
	if serial == 0 {
		t.Fatal("a's own Hello ended, so nothing is left to test")
	}
	_, err := a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: testStreamTarget})
	var reject *StreamRejectError
	if !errors.As(err, &reject) || reject.Code != protocol.StreamRejectCode_SR_INVALID {
		t.Fatalf("an open of another target: %v", err)
	}
	if now := a.subprotocol.standingHelloSerial(b.clientId); now != serial {
		t.Errorf("an open of another target ran a Hello: %d, %d before", now, serial)
	}
	stream, err := a.subprotocol.OpenStream(t.Context(), Id(b.clientId), &StreamOpenRequest{Target: openTarget, Restricted: true})
	if err != nil {
		t.Fatalf("the store of the peer that let it go: %v", err)
	}
	incoming := testAwait(t, open, "the store's accept")
	if incoming.Peer == nil || !incoming.Peer.Restricted {
		t.Errorf("incoming peer %+v", incoming.Peer)
	}
	stream.Close()
	incoming.Stream.Close()
}

func TestRestrictedPeerIsNeverAWitness(t *testing.T) {
	_, _, a, b := newTestRestrictedPair(t, true)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.subprotocol.verifiedClientOf(a.sidecarId); ok {
		t.Errorf("a restricted peer resolves as a witness")
	}
	if _, ok := a.subprotocol.verifiedClientOf(b.sidecarId); !ok {
		t.Errorf("the ordinary twin does not resolve")
	}
}

// Once the peer's admission lands in this side's state, the restricted Hello closes, the next one verifies
// against the admission, and the first-use pin is gone.
func TestRestrictedPinReplacedOnceAdmitted(t *testing.T) {
	_, authority, a, b := newTestRestrictedPair(t, true)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.store.Open(restrictedPinName(a.sidecarId)); err != nil {
		t.Fatalf("no first-use pin: %v", err)
	}
	authority.admit(a.sidecarId, a.identitySeed, nil)
	if b.subprotocol.peerAdmissionStands(a.clientId) {
		t.Fatalf("the restricted Hello still stands once the peer is admitted")
	}
	if err := b.subprotocol.EnsureHello(t.Context(), Id(a.clientId)); err != nil {
		t.Fatal(err)
	}
	peer, ok := b.subprotocol.PeerIdentity(Id(a.clientId))
	if !ok || peer.Restricted || peer.Admission == nil {
		t.Fatalf("after admission: %+v", peer)
	}
	if _, err := b.store.Open(restrictedPinName(a.sidecarId)); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("the first-use pin outlived the admission: %v", err)
	}
}

// The predicate turned off closes a restricted session that stood.
func TestRestrictedClosesWhenThePredicateGoesOff(t *testing.T) {
	_, _, a, b := newTestRestrictedPair(t, false)
	on := testRestrictedOn(a, b)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	on.Store(false)
	if b.subprotocol.peerAdmissionStands(a.clientId) {
		t.Fatalf("a restricted session stands with the predicate off")
	}
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatalf("the gate stayed open")
	}
}
