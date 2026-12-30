//go:build !sidecar_http && !js

// A sidecar stream's frames held to the session its open went on (stream_session.go; QD-1864, D-PROTO-28): across a
// rekey a frame at the new epoch waits for the opener's fresh Hello, which connect's word that a session moved or a
// frame of the opener's own stream starts at once, and reaches the stream in order once that Hello proves the epoch; a
// frame from a session no Hello proved, as a party holding the peer's ClientKey could make, never reaches the stream,
// whose held frames reset it IDENTITY at StreamSessionHoldTimeout, past the hold's bounds, or when the held epoch is
// left unproved; a frame on another of the pair's sessions is dropped; and a stream outlives HelloCacheTimeout while
// its epoch holds.

package sidecar

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
)

// Two sidecars with a stream open between them that carried bytes once: the opener's frames arrive at the acceptor
// on its server-role slot, as those of a session the opener started do in connect, and the acceptor's at the opener on
// its own client-role slot.
func newTestStreamSessionPair(t *testing.T, adjust func(settings *SidecarProtocolSettings)) (*testRpcPair, *testRpcSide, *testRpcSide, *SubprotocolStream, *SubprotocolStream) {
	t.Helper()
	pair, opener, acceptor := newTestStreamSides(t, adjust)
	func() {
		opener.stateLock.Lock()
		defer opener.stateLock.Unlock()
		opener.presentsServerSlot = true
	}()
	incomings := testStreamAccepting(t, acceptor, testStreamTarget)
	opened, accepted := testStreamOpen(t, opener, acceptor, incomings, nil)
	t.Cleanup(func() {
		opened.Close()
		accepted.Close()
	})
	testStreamCarries(t, opened, accepted, testStreamSessionFirstBytes)
	return pair, opener, acceptor, opened, accepted
}

// What newTestStreamSessionPair's stream carried first.
const testStreamSessionFirstBytes = "before the rekey"

// Writes data on from and reads it whole at to.
func testStreamCarries(t *testing.T, from *SubprotocolStream, to *SubprotocolStream, data string) {
	t.Helper()
	if _, err := from.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if got, err := testStreamReadSoon(t, to, len(data)); err != nil || string(got) != data {
		t.Fatalf("read %q, %v; want %q", got, err, data)
	}
}

// Reads exactly n bytes from stream, failing the test if they do not come within testSubprotocolAwaitTimeout of real
// time, rather than hanging on a frame that is held.
func testStreamReadSoon(t *testing.T, stream *SubprotocolStream, n int) ([]byte, error) {
	t.Helper()
	type readResult struct {
		data []byte
		err  error
	}
	results := make(chan readResult, 1)
	go func() {
		data := make([]byte, n)
		_, err := io.ReadFull(stream, data)
		results <- readResult{data: data, err: err}
	}()
	result := testAwait(t, results, "read")
	return result.data, result.err
}

// The session stream is held to now.
func testStreamSessionOf(stream *SubprotocolStream) subprotocolSession {
	stream.stateLock.Lock()
	defer stream.stateLock.Unlock()
	return stream.session
}

// How many bytes stream has taken from its peer.
func testStreamReceivedOffset(stream *SubprotocolStream) uint64 {
	stream.stateLock.Lock()
	defer stream.stateLock.Unlock()
	return stream.state.receivedOffset
}

// How many frames stream holds for a Hello.
func testStreamHeldCount(stream *SubprotocolStream) int {
	stream.stateLock.Lock()
	defer stream.stateLock.Unlock()
	return len(stream.hold.frames)
}

// Hands to a frame of stream's carrying message from from, on the session the Peer peer names.
func testStreamFrameFrom(t *testing.T, from *testRpcSide, to *testRpcSide, stream *SubprotocolStream, messageType protocol.MessageType, message proto.Message, peer connect.Peer) {
	t.Helper()
	body, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	to.subprotocol.receive(connect.SourceId(from.clientId), &protocol.Envelope{
		Version:  WireVersionMajor,
		Type:     uint32(messageType),
		Flags:    EnvelopeFlagNoReply,
		StreamId: stream.streamId,
		Body:     body,
	}, peer)
}

// The Peer of a frame from from at to on to's own client-role slot at epoch, which from's frames to it never ride.
func testRpcPeerOnTheClientSlot(from *testRpcSide, to *testRpcSide, epoch connect.Id) connect.Peer {
	peer := testRpcPeerAtEpoch(from, to, epoch)
	peer.Principal = strings.TrimSuffix(peer.Principal, "/"+testRpcServerSlotText)
	return peer
}

// Waits for stream's end, answering the reset that ended it.
func testStreamAwaitReset(t *testing.T, stream *SubprotocolStream) *StreamResetError {
	t.Helper()
	_, err := testStreamReadSoon(t, stream, 1)
	var resetErr *StreamResetError
	if !errors.As(err, &resetErr) {
		t.Fatalf("read past the end: %v", err)
	}
	return resetErr
}

// The opener's bytes after a rekey wait at the acceptor, which runs no Hello of its own, until connect's word that the
// opener's session moved has the opener prove the new epoch: then they reach the acceptor's reader in order, both ends
// are held to the new epoch, and bytes go both ways with nothing more held.
func TestStreamFramesAtANewEpochWaitForTheOpenersHello(t *testing.T) {
	pair, opener, acceptor, opened, accepted := newTestStreamSessionPair(t, nil)
	if slot := testStreamSessionOf(accepted).slot; slot.role != connectprotocol.SequenceRole_SequenceRoleServer || slot.companion {
		t.Fatalf("the acceptor's stream rides slot %+v", slot)
	}
	if slot := testStreamSessionOf(opened).slot; slot != ownSessionSlot() {
		t.Fatalf("the opener's stream rides slot %+v", slot)
	}
	hellos := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO))
	first := testStreamSessionOf(accepted).epoch
	if first != testStreamSessionOf(opened).epoch || first != pair.epochOf(opener.clientId, acceptor.clientId) {
		t.Fatal("the stream's ends are held to different epochs")
	}

	second := pair.rekey(opener.clientId, acceptor.clientId)
	const after = "after the rekey"
	if _, err := opened.Write([]byte(after)); err != nil {
		t.Fatal(err)
	}
	if held := acceptor.subprotocol.StreamStats().SessionHeldFrameCount; held != 1 || testStreamHeldCount(accepted) != 1 {
		t.Fatalf("the acceptor held %d frames, %d still", held, testStreamHeldCount(accepted))
	}
	if offset := testStreamReceivedOffset(accepted); offset != uint64(len(testStreamSessionFirstBytes)) {
		t.Fatalf("the acceptor took %d B before a Hello proved the new epoch", offset)
	}
	if epoch := testStreamSessionOf(accepted).epoch; epoch != first {
		t.Fatal("the acceptor's stream moved to an epoch no Hello proved")
	}

	// connect's word, as the new epoch establishes at the opener
	opener.moveSessions()
	if got, err := testStreamReadSoon(t, accepted, len(after)); err != nil || string(got) != after {
		t.Fatalf("read %q, %v", got, err)
	}
	if got := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO)); got != hellos+1 {
		t.Fatalf("the opener sent %d Hellos, want 1", got-hellos)
	}
	if count := opener.subprotocol.StreamStats().SessionHelloCount; count != 1 {
		t.Fatalf("the opener started %d Hellos for its stream", count)
	}
	if count := len(testSentMessages(acceptor.sent(), protocol.MessageType_HELLO)); count != 0 {
		t.Fatalf("the acceptor sent %d Hellos", count)
	}
	testAwaitStreamSessionEpoch(t, opened, second)
	if epoch := testStreamSessionOf(accepted).epoch; epoch != second {
		t.Fatal("the acceptor's stream is not held to the epoch the Hello proved")
	}
	// The Hello also has the acceptor ask, once, whether the opener still holds the stream (stream_restart.go). That question
	// races the HelloResult, and one that comes first is held until the result proves its epoch.
	asked := opener.subprotocol.StreamStats().SessionHeldFrameCount
	if 1 < asked {
		t.Fatalf("the opener held %d frames, want the acceptor's question at most", asked)
	}
	testStreamCarries(t, accepted, opened, "back at the new epoch")
	testStreamCarries(t, opened, accepted, "on at the new epoch")
	if held := acceptor.subprotocol.StreamStats().SessionHeldFrameCount; held != 1 {
		t.Fatalf("the acceptor held %d frames in all, want the one", held)
	}
	if held := opener.subprotocol.StreamStats().SessionHeldFrameCount; held != asked {
		t.Fatalf("the opener held %d frames once its stream was at the new epoch", held-asked)
	}
	if count := opener.subprotocol.StreamStats().SessionHelloCount; count != 1 {
		t.Fatalf("the opener started %d Hellos for its stream in all", count)
	}
}

// An opener's session gets a new epoch at a new send sequence, as the first open after a Hello starts one on the lane that the Hello let it
// take. Where the acceptor has it first, its gate refuses the open, and the refusal reaches the opener at the epoch that the Hello proved,
// with no word from connect. The open goes once more under one fresh Hello. A listener's own INVALID is asked once, whatever wait it names.
func TestStreamOpenGoesAgainWhereTheAcceptorHasTheNewEpochFirst(t *testing.T) {
	pair, acceptor, opener := newTestStreamSides(t, nil)
	incomings := testStreamAccepting(t, acceptor, testStreamTarget)
	if err := opener.subprotocol.EnsureHello(t.Context(), Id(acceptor.clientId)); err != nil {
		t.Fatal(err)
	}
	first := pair.epochOf(opener.clientId, acceptor.clientId)
	hellos := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO))
	var moves, refusals atomic.Int64
	opener.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		switch {
		case from == opener && envelope.Type == uint32(protocol.MessageType_STREAM_OPEN) && moves.Add(1) == 1:
			pair.rekey(opener.clientId, acceptor.clientId)
		case from == acceptor && envelope.Type == uint32(protocol.MessageType_STREAM_REJECT) && refusals.Add(1) == 1:
			to.subprotocol.receive(connect.SourceId(from.clientId), envelope, testRpcPeerOnTheClientSlot(from, to, first))
			return nil
		}
		return envelope
	})
	stream, accepted := testStreamOpen(t, opener, acceptor, incomings, nil)
	opener.setDeliver(nil)
	if refusals.Load() != 1 || moves.Load() != 2 {
		t.Fatalf("%d refusals of %d opens", refusals.Load(), moves.Load())
	}
	if got := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO)); got != hellos+1 {
		t.Fatalf("the opener sent %d Hellos, want 1", got-hellos)
	}
	testStreamCarries(t, stream, accepted, "at the new epoch")

	const refusingTarget = "examplenet:refusing"
	var asked atomic.Int64
	if _, err := acceptor.subprotocol.Listen(refusingTarget, func(ctx context.Context, incoming *StreamIncoming) error {
		asked.Add(1)
		return &StreamRejectError{Code: protocol.StreamRejectCode_SR_INVALID, RetryAfter: streamProofEndedRetryAfterMs * time.Millisecond}
	}); err != nil {
		t.Fatal(err)
	}
	var rejectErr *StreamRejectError
	_, err := opener.subprotocol.OpenStream(t.Context(), Id(acceptor.clientId), &StreamOpenRequest{Target: refusingTarget})
	if !errors.As(err, &rejectErr) || rejectErr.Code != protocol.StreamRejectCode_SR_INVALID || rejectErr.RetryAfter != 0 || asked.Load() != 1 {
		t.Fatalf("a listener that refused was asked %d times: %v", asked.Load(), err)
	}
}

// The acceptor's gate can end the proof of the opener's session for a reason that ends nothing at the opener: connect tells it that the
// opener lost the session that the acceptor started, a send of its own has an ack error, its own Hello fails, HelloCacheTimeout passes
// there first, or a session of each side moved. The opener's Hello stands, for HelloCacheTimeout, over a session that never moved, so the
// refusal alone can tell it. The open goes once more under one fresh Hello, and the next one goes with none.
func TestStreamOpenGoesAgainWhereTheAcceptorAloneEndedTheProof(t *testing.T) {
	serverSlot := ownSessionSlot()
	serverSlot.role = connectprotocol.SequenceRole_SequenceRoleServer
	for _, c := range []struct {
		name string
		end  func(pair *testRpcPair, opener *testRpcSide, acceptor *testRpcSide)
	}{
		{name: "the opener lost the acceptor's session", end: func(pair *testRpcPair, opener *testRpcSide, acceptor *testRpcSide) {
			acceptor.losePeerSession(opener.clientId)
		}},
		{name: "an ack error of the acceptor's send", end: func(pair *testRpcPair, opener *testRpcSide, acceptor *testRpcSide) {
			acceptor.subprotocol.forgetPeerOnAckError(opener.clientId)(errors.New("synthetic ack timeout"))
		}},
		{name: "the acceptor's own Hello failed", end: func(pair *testRpcPair, opener *testRpcSide, acceptor *testRpcSide) {
			setSessionEpoch := func(onSessionEpoch func(peerId connect.Id, epoch connect.Id) (connect.Id, error)) {
				acceptor.stateLock.Lock()
				defer acceptor.stateLock.Unlock()
				acceptor.onSessionEpoch = onSessionEpoch
			}
			// connect names the session for the Hello's proof, and has none left at the HelloResult's
			setSessionEpoch(func(peerId connect.Id, epoch connect.Id) (connect.Id, error) {
				if epoch != (connect.Id{}) {
					return connect.Id{}, connect.ErrSessionExporterUnavailable
				}
				return pair.viewEpochOf(acceptor.clientId, peerId), nil
			})
			defer setSessionEpoch(nil)
			if err := acceptor.subprotocol.EnsureHello(t.Context(), Id(opener.clientId)); err == nil {
				t.Fatal("the acceptor's own Hello verified")
			}
		}},
		{name: "the opener's Hello ran out at the acceptor first", end: func(pair *testRpcPair, opener *testRpcSide, acceptor *testRpcSide) {
			acceptor.clock.Advance(acceptor.settings.HelloCacheTimeout)
		}},
		{name: "the opener's session moved and then the acceptor's", end: func(pair *testRpcPair, opener *testRpcSide, acceptor *testRpcSide) {
			if err := acceptor.subprotocol.EnsureHello(t.Context(), Id(opener.clientId)); err != nil {
				t.Fatal(err)
			}
			for _, slot := range []subprotocolSessionSlot{serverSlot, ownSessionSlot()} {
				acceptor.subprotocol.endMovedSession(opener.clientId, subprotocolSession{slot: slot, epoch: connect.NewId(), ok: true})
			}
		}},
	} {
		func() {
			t.Log(c.name)
			pair, opener, acceptor := newTestStreamSides(t, nil)
			func() {
				opener.stateLock.Lock()
				defer opener.stateLock.Unlock()
				opener.presentsServerSlot = true
			}()
			// each side's Hello and its answer ride the session that the side started
			opener.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
				peer := testRpcPeerOnTheClientSlot(from, to, pair.epochOf(from.clientId, to.clientId))
				switch {
				case from == acceptor && envelope.Type == uint32(protocol.MessageType_HELLO):
					peer.Principal += "/" + testRpcServerSlotText
				case from == opener && envelope.Type == uint32(protocol.MessageType_HELLO_RESULT):
				default:
					return envelope
				}
				to.subprotocol.receive(connect.SourceId(from.clientId), envelope, peer)
				return nil
			})
			incomings := testStreamAccepting(t, acceptor, testStreamTarget)
			if err := opener.subprotocol.EnsureHello(t.Context(), Id(acceptor.clientId)); err != nil {
				t.Fatal(err)
			}
			serial := opener.subprotocol.standingHelloSerial(acceptor.clientId)
			c.end(pair, opener, acceptor)
			if serial == 0 || opener.subprotocol.standingHelloSerial(acceptor.clientId) != serial || acceptor.subprotocol.peerVerified(opener.clientId) {
				t.Fatal("the proof did not end at the acceptor alone")
			}

			hellos := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO))
			for _, data := range []string{"after the ending", "and once more"} {
				stream, err := opener.subprotocol.OpenStream(t.Context(), Id(acceptor.clientId), &StreamOpenRequest{Target: testStreamTarget})
				if err != nil {
					t.Errorf("%s: an open %s: %v", c.name, data, err)
					return
				}
				accepted := testAwait(t, incomings, "the accept").Stream
				testStreamCarries(t, stream, accepted, data)
				stream.Close()
				accepted.Close()
				if got := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO)); got != hellos+1 {
					t.Errorf("%s: %s: the opener sent %d Hellos, want 1", c.name, data, got-hellos)
				}
			}
			if rejects := len(testSentMessages(acceptor.sent(), protocol.MessageType_STREAM_REJECT)); rejects != 1 {
				t.Errorf("%s: the gate rejected %d opens, want 1", c.name, rejects)
			}
		}()
	}
}

// Waits until stream is held to epoch, which the HelloResult that proved it moves the opener's stream to on a Hello's
// goroutine, waking what waits on the stream as it does.
func testAwaitStreamSessionEpoch(t *testing.T, stream *SubprotocolStream, epoch connect.Id) {
	t.Helper()
	guard := time.After(testSubprotocolAwaitTimeout)
	for {
		var changed chan struct{}
		moved := func() bool {
			stream.stateLock.Lock()
			defer stream.stateLock.Unlock()
			changed = stream.changed
			return stream.session.epoch == epoch
		}()
		if moved {
			return
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatalf("the stream never moved to epoch %s", epoch)
		}
	}
}

// The acceptor's bytes after a rekey reach the opener on its own session at the new epoch: the opener holds them and
// runs its fresh Hello at once, with no word from connect, and they reach its reader once the Hello proves the epoch.
func TestStreamFrameAtANewEpochStartsTheOpenersHelloAtOnce(t *testing.T) {
	pair, opener, acceptor, opened, accepted := newTestStreamSessionPair(t, nil)
	hellos := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO))
	second := pair.rekey(opener.clientId, acceptor.clientId)
	const after = "down after the rekey"
	if _, err := accepted.Write([]byte(after)); err != nil {
		t.Fatal(err)
	}
	if got, err := testStreamReadSoon(t, opened, len(after)); err != nil || string(got) != after {
		t.Fatalf("read %q, %v", got, err)
	}
	stats := opener.subprotocol.StreamStats()
	if stats.SessionHeldFrameCount < 1 || stats.SessionHelloCount != 1 {
		t.Fatalf("the opener held %d frames and started %d Hellos", stats.SessionHeldFrameCount, stats.SessionHelloCount)
	}
	if got := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO)); got != hellos+1 {
		t.Fatalf("the opener sent %d Hellos, want 1", got-hellos)
	}
	if held := acceptor.subprotocol.StreamStats().SessionHeldFrameCount; held != 0 {
		t.Fatalf("the acceptor held %d frames", held)
	}
	if epoch := testStreamSessionOf(opened).epoch; epoch != second {
		t.Fatal("the opener's stream is not held to the epoch its Hello proved")
	}
	testStreamCarries(t, opened, accepted, "up at the new epoch")
}

// A party holding the opener's ClientKey makes a session of its own under that key, which no Hello proves (§6.4's
// session proof), and sends the acceptor a StreamData for the open stream from it: the acceptor holds it, its reader
// never sees a byte of it, and at StreamSessionHoldTimeout the stream resets with IDENTITY at both ends. A frame on
// another of the pair's sessions than the stream's is dropped at once and leaves the stream as it was.
func TestStreamFrameFromASessionNoHelloProvedNeverReachesTheStream(t *testing.T) {
	_, opener, acceptor, opened, accepted := newTestStreamSessionPair(t, func(settings *SidecarProtocolSettings) {
		settings.StreamSessionHoldTimeout = 5 * time.Second
	})
	offset := uint64(len(testStreamSessionFirstBytes))

	// the acceptor's own client-role session, which the opener's frames to it never ride
	testStreamFrameFrom(t, opener, acceptor, accepted, protocol.MessageType_STREAM_DATA, &protocol.StreamData{Offset: offset, Data: []byte("another slot")},
		testRpcPeerOnTheClientSlot(opener, acceptor, testStreamSessionOf(accepted).epoch))
	if stats := acceptor.subprotocol.StreamStats(); stats.SessionDroppedFrameCount != 1 || stats.SessionHeldFrameCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
	if testStreamReceivedOffset(accepted) != offset {
		t.Fatal("a frame on another session reached the stream")
	}

	start := acceptor.clock.Now()
	forged := connect.NewId()
	testStreamFrameFrom(t, opener, acceptor, accepted, protocol.MessageType_STREAM_DATA, &protocol.StreamData{Offset: offset, Data: []byte("forged")},
		testRpcPeerAtEpoch(opener, acceptor, forged))
	if stats := acceptor.subprotocol.StreamStats(); stats.SessionHeldFrameCount != 1 || stats.IdentityResetCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
	if testStreamReceivedOffset(accepted) != offset {
		t.Fatal("a frame from a session no Hello proved reached the stream")
	}
	testAwaitStreamKeepaliveArmed(t, acceptor, start.Add(acceptor.settings.StreamSessionHoldTimeout))
	acceptor.clock.Advance(acceptor.settings.StreamSessionHoldTimeout)
	if reset := testStreamAwaitReset(t, accepted); reset.Code != protocol.StreamResetCode_RST_IDENTITY || !reset.Local {
		t.Fatalf("the acceptor's end: %v", reset)
	}
	if reset := testStreamAwaitReset(t, opened); reset.Code != protocol.StreamResetCode_RST_IDENTITY || reset.Local {
		t.Fatalf("the opener's end: %v", reset)
	}
	if testStreamReceivedOffset(accepted) != offset {
		t.Fatal("the held frame reached the stream")
	}
	if stats := acceptor.subprotocol.StreamStats(); stats.IdentityResetCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
	testStreamsSettled(t, acceptor)
}

// Frames held for a Hello stay within the stream's credit: past StreamSessionHoldControlFrameCount frames other than
// StreamData, or StreamData past the credit the stream committed, the stream resets with IDENTITY at once, and up to
// either bound it holds them and runs on.
func TestStreamHoldPastItsBoundsResets(t *testing.T) {
	_, opener, acceptor, _, accepted := newTestStreamSessionPair(t, func(settings *SidecarProtocolSettings) {
		settings.StreamSessionHoldControlFrameCount = 2
	})
	forged := testRpcPeerAtEpoch(opener, acceptor, connect.NewId())
	for i := range 3 {
		testStreamFrameFrom(t, opener, acceptor, accepted, protocol.MessageType_STREAM_WINDOW, &protocol.StreamWindow{}, forged)
		if stats := acceptor.subprotocol.StreamStats(); i < 2 && (testStreamHeldCount(accepted) != i+1 || stats.IdentityResetCount != 0) {
			t.Fatalf("window %d: %d held, stats %+v", i, testStreamHeldCount(accepted), stats)
		}
	}
	if reset := testStreamAwaitReset(t, accepted); reset.Code != protocol.StreamResetCode_RST_IDENTITY {
		t.Fatalf("past the frame bound: %v", reset)
	}

	_, opener, acceptor, _, accepted = newTestStreamSessionPair(t, nil)
	forged = testRpcPeerAtEpoch(opener, acceptor, connect.NewId())
	committed := func() int64 {
		accepted.stateLock.Lock()
		defer accepted.stateLock.Unlock()
		return accepted.state.committed
	}()
	data := make([]byte, MaxStreamDataByteCount)
	offset := uint64(len(testStreamSessionFirstBytes))
	fitCount := int(committed / int64(len(data)))
	for i := range fitCount + 1 {
		testStreamFrameFrom(t, opener, acceptor, accepted, protocol.MessageType_STREAM_DATA,
			&protocol.StreamData{Offset: offset + uint64(i*len(data)), Data: data}, forged)
		if i < fitCount && (testStreamHeldCount(accepted) != i+1 || acceptor.subprotocol.StreamStats().IdentityResetCount != 0) {
			t.Fatalf("data %d of %d B committed: %d held", i, committed, testStreamHeldCount(accepted))
		}
	}
	if reset := testStreamAwaitReset(t, accepted); reset.Code != protocol.StreamResetCode_RST_IDENTITY {
		t.Fatalf("past the credit: %v", reset)
	}
}

// Frames held at one epoch, then a frame at yet another: the held epoch was left unproved and no Hello will now prove
// it, so the stream resets with IDENTITY at once, its held bytes never read.
func TestStreamHeldEpochLeftUnprovedResets(t *testing.T) {
	_, opener, acceptor, _, accepted := newTestStreamSessionPair(t, nil)
	offset := uint64(len(testStreamSessionFirstBytes))
	testStreamFrameFrom(t, opener, acceptor, accepted, protocol.MessageType_STREAM_DATA, &protocol.StreamData{Offset: offset, Data: []byte("held")},
		testRpcPeerAtEpoch(opener, acceptor, connect.NewId()))
	if testStreamHeldCount(accepted) != 1 {
		t.Fatal("nothing held")
	}
	testStreamFrameFrom(t, opener, acceptor, accepted, protocol.MessageType_STREAM_DATA, &protocol.StreamData{Offset: offset + 4, Data: []byte("later")},
		testRpcPeerAtEpoch(opener, acceptor, connect.NewId()))
	if reset := testStreamAwaitReset(t, accepted); reset.Code != protocol.StreamResetCode_RST_IDENTITY || !reset.Local {
		t.Fatalf("the acceptor's end: %v", reset)
	}
	if testStreamReceivedOffset(accepted) != offset {
		t.Fatal("held bytes reached the stream")
	}
}

// A stream keeps the epoch it is held to itself, so it outlives HelloCacheTimeout, which ends the gate's record, while
// that epoch holds: its frames go both ways past it with no Hello run and nothing held.
func TestStreamOutlivesHelloCacheTimeoutWhileItsEpochHolds(t *testing.T) {
	_, opener, acceptor, opened, accepted := newTestStreamSessionPair(t, func(settings *SidecarProtocolSettings) {
		settings.HelloCacheTimeout = time.Second
	})
	hellos := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO))
	for _, side := range []*testRpcSide{opener, acceptor} {
		side.clock.Advance(2 * time.Second)
	}
	if opener.subprotocol.peerVerified(acceptor.clientId) || acceptor.subprotocol.peerVerified(opener.clientId) {
		t.Fatal("a Hello stood past HelloCacheTimeout")
	}
	testStreamCarries(t, opened, accepted, "past the cache")
	testStreamCarries(t, accepted, opened, "and back")
	if got := len(testSentMessages(opener.sent(), protocol.MessageType_HELLO)); got != hellos {
		t.Fatalf("%d Hellos ran", got-hellos)
	}
	if held := acceptor.subprotocol.StreamStats().SessionHeldFrameCount + opener.subprotocol.StreamStats().SessionHeldFrameCount; held != 0 {
		t.Fatalf("%d frames held", held)
	}
}
