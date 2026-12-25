//go:build !sidecar_http && !js

// Streams with a peer that restarted (stream_restart.go): whoever only waits on one reads its end as the restarted
// peer comes back, whichever side opened it; a peer that kept the stream is asked at no loss; and only a stream the
// dispatcher never held is answered so, never one that ended there.

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A read that waits on a peer which restarted under its identity ends with PEER_TIMEOUT, and gives back its credit, as
// that peer is back: on connect's word that it lost its session with this client, or on its first Hello at the new
// epoch, on a stream this side opened and on one it accepted. The restarted peer's traffic keeps the keepalive content,
// and no clock moves here, so nothing else would end the read.
func TestStreamReadEndsOnceItsPeerRestarted(t *testing.T) {
	for _, readerOpens := range []bool{true, false} {
		for _, reported := range []bool{true, false} {
			pair := newTestRpcPair(t)
			reader := pair.add(nil, nil)
			peerId, peerIdentity := connect.NewId(), newTestRpcIdentity()
			start := func() *testRpcSide {
				side := pair.addClient(peerId, peerIdentity, nil)
				side.stateLock.Lock()
				defer side.stateLock.Unlock()
				// an opener's frames arrive on its acceptor's server-role slot
				side.presentsServerSlot = !readerOpens
				return side
			}
			gone := start()
			var waiting *SubprotocolStream
			if readerOpens {
				opened, accepted := testStreamOpen(t, reader, gone, testStreamAccepting(t, gone, testStreamTarget), nil)
				testStreamCarries(t, accepted, opened, "before")
				waiting = opened
			} else {
				opened, accepted := testStreamOpen(t, gone, reader, testStreamAccepting(t, reader, testStreamTarget), nil)
				testStreamCarries(t, opened, accepted, "before")
				waiting = accepted
			}
			reads := make(chan error, 1)
			go func() {
				_, err := waiting.Read(make([]byte, 8))
				reads <- err
			}()

			gone.subprotocol.Close()
			gone.cancel()
			restarted := start()
			pair.rekey(reader.clientId, peerId)
			if reported {
				reader.losePeerSession(peerId)
			}
			if !reported || !readerOpens {
				// the opener of a stream proves its session, which the answer rides
				if err := restarted.subprotocol.EnsureHello(t.Context(), Id(reader.clientId)); err != nil {
					t.Fatal(err)
				}
			}
			err := testAwait(t, reads, "the end of a read whose peer restarted")
			var resetErr *StreamResetError
			if !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_PEER_TIMEOUT || resetErr.Local {
				t.Errorf("reader opens %t, reported %t: read %v", readerOpens, reported, err)
			}
			testStreamsSettled(t, reader)
		}
	}
}

// A peer that let an idle session go, or whose session moved to a new epoch, and kept its streams is asked and takes
// nothing from it: the stream carries bytes both ways after, and neither end resets.
func TestStreamAPeerKeptOutlivesTheQuestion(t *testing.T) {
	pair, opener, acceptor, opened, accepted := newTestStreamSessionPair(t, nil)
	windows := func(side *testRpcSide) int {
		return len(testSentOfType(side, protocol.MessageType_STREAM_WINDOW))
	}
	asked := func(side *testRpcSide, before int) {
		t.Helper()
		testAwaitSent(t, side, func([]*protocol.Envelope) bool {
			return before < windows(side)
		})
	}
	before := windows(opener)
	opener.losePeerSession(acceptor.clientId)
	asked(opener, before)
	before = windows(acceptor)
	acceptor.losePeerSession(opener.clientId)
	asked(acceptor, before)
	testStreamCarries(t, opened, accepted, "after the reports")

	before = windows(acceptor)
	pair.rekey(opener.clientId, acceptor.clientId)
	opener.moveSessions()
	asked(acceptor, before)
	testStreamCarries(t, opened, accepted, "at the new epoch")
	testStreamCarries(t, accepted, opened, "and back")
	for _, side := range []*testRpcSide{opener, acceptor} {
		if resets := testSentOfType(side, protocol.MessageType_STREAM_RESET); len(resets) != 0 {
			t.Errorf("%d resets sent", len(resets))
		}
	}
}

// A late frame of a stream that finished here is dropped without a word, since its sender may still read what the
// stream brought it, and so is a reset or a reject of any stream. A frame of a stream this dispatcher never held, of
// either side's ids, is answered with a PEER_TIMEOUT that names no final size, one at least for all of a stream's frames
// and never more than one for each.
func TestStreamAnswersOnlyForStreamsItNeverHeld(t *testing.T) {
	_, a, b := newTestStreamSides(t, nil)
	opened, accepted := testStreamOpen(t, b, a, testStreamAccepting(t, a, testStreamTarget), nil)
	back, backAccepted := testStreamOpen(t, a, b, testStreamAccepting(t, b, testStreamTarget), nil)
	for _, stream := range []*SubprotocolStream{opened, accepted, back, backAccepted} {
		stream.Close()
	}
	testStreamsSettled(t, a)
	late := func(streamId uint64, messageType protocol.MessageType, message proto.Message) {
		t.Helper()
		testStreamLateFrame(t, b, a, streamId, messageType, message)
	}
	answered := func(streamId uint64) {
		t.Helper()
		late(streamId, protocol.MessageType_STREAM_ACCEPT, &protocol.StreamAccept{Window: 1})
		late(streamId, protocol.MessageType_STREAM_DATA, &protocol.StreamData{Data: []byte("late")})
		late(streamId, protocol.MessageType_STREAM_WINDOW, &protocol.StreamWindow{MaxOffset: 1})
		late(streamId, protocol.MessageType_STREAM_CLOSE, &protocol.StreamClose{})
	}
	resets := len(testSentOfType(a, protocol.MessageType_STREAM_RESET))
	answered(opened.StreamId())
	answered(back.StreamId())
	late(opened.StreamId()-2, protocol.MessageType_STREAM_RESET, &protocol.StreamReset{Code: uint32(protocol.StreamResetCode_RST_CANCELLED)})
	late(opened.StreamId()-2, protocol.MessageType_STREAM_REJECT, &protocol.StreamReject{Code: uint32(protocol.StreamRejectCode_SR_BUSY)})
	// the ids before each side's first here, which a dispatcher before this one had, and one no open has come for
	want := []uint64{}
	for _, streamId := range []uint64{opened.StreamId() - 2, back.StreamId() - 2, opened.StreamId() + 2} {
		answered(streamId)
		want = append(want, streamId)
	}
	// the answers go in order, so one to a frame before the last stream's has gone once the last stream's has
	testAwaitSent(t, a, func([]*protocol.Envelope) bool {
		return testStreamResetTo(a, want[len(want)-1])
	})
	counts := map[uint64]int{}
	for i, envelope := range testSentOfType(a, protocol.MessageType_STREAM_RESET)[resets:] {
		reset := &protocol.StreamReset{}
		if err := proto.Unmarshal(envelope.Body, reset); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(want, envelope.StreamId) || envelope.Flags != EnvelopeFlagNoReply ||
			reset.Code != uint32(protocol.StreamResetCode_RST_PEER_TIMEOUT) || reset.FinalOffset != streamFinalOffsetUnknown {
			t.Errorf("answer %d: stream %d, flags %d, %v; want one of the streams %d", i, envelope.StreamId, envelope.Flags, reset, want)
		}
		counts[envelope.StreamId] += 1
	}
	for _, streamId := range want {
		if count := counts[streamId]; count < 1 || 4 < count {
			t.Errorf("stream %d: %d answers to 4 frames", streamId, count)
		}
	}
}

// Has from send to one frame of a stream, as a side whose stream runs would.
func testStreamLateFrame(t *testing.T, from *testRpcSide, to *testRpcSide, streamId uint64, messageType protocol.MessageType, message proto.Message) {
	t.Helper()
	body, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := from.send(to.clientId, &protocol.Envelope{
		Version: WireVersionMajor, Type: uint32(messageType), Flags: EnvelopeFlagNoReply, StreamId: streamId, Body: body,
	}, nil, 0); err != nil {
		t.Fatal(err)
	}
}

// Whether side has sent a reset of streamId.
func testStreamResetTo(side *testRpcSide, streamId uint64) bool {
	return slices.ContainsFunc(testSentOfType(side, protocol.MessageType_STREAM_RESET), func(envelope *protocol.Envelope) bool {
		return envelope.StreamId == streamId
	})
}

// A peer that wrote through this side's restart sends its whole window again. While the answer to the first of its frames
// is on its way, the others ask for none, so the answers and refusals of every other peer keep the reply queue.
func TestStreamAnswersARunOfFramesOnce(t *testing.T) {
	_, a, b := newTestStreamSides(t, nil)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	a.onSend = func(envelope *protocol.Envelope, destinationId connect.Id) {
		if envelope.Type == uint32(protocol.MessageType_STREAM_RESET) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	opened, _ := testStreamOpen(t, b, a, testStreamAccepting(t, a, testStreamTarget), nil)
	lost, other := opened.StreamId()-2, opened.StreamId()+2
	offset := uint64(0)
	write := func() {
		data := []byte("sent again")
		testStreamLateFrame(t, b, a, lost, protocol.MessageType_STREAM_DATA, &protocol.StreamData{Offset: offset, Data: data})
		offset += uint64(len(data))
	}
	write()
	testAwait(t, entered, "answer to the first frame")
	for range 2 * a.settings.PeerQueueMessageCount {
		write()
	}
	if queued, dropped := len(a.subprotocol.replies), a.subprotocol.stats.replyDroppedCount.Load(); queued != 0 || dropped != 0 {
		t.Errorf("%d answers wait and %d were dropped beside the one on its way", queued, dropped)
	}
	testStreamLateFrame(t, b, a, other, protocol.MessageType_STREAM_WINDOW, &protocol.StreamWindow{MaxOffset: 1})
	close(release)
	testAwaitSent(t, a, func([]*protocol.Envelope) bool {
		return testStreamResetTo(a, other)
	})
	if resets := testSentOfType(a, protocol.MessageType_STREAM_RESET); len(resets) != 2 {
		t.Errorf("%d answers for two streams", len(resets))
	}
}

// Whoever only reads asks a restarted peer once. The answer connect refuses, its session to the asker still being
// established, or the reply queue had no room for, goes again CallSendRetryInterval on, with no other frame to bring it.
func TestStreamAnswerGoesAgain(t *testing.T) {
	for _, full := range []bool{false, true} {
		_, a, b := newTestStreamSides(t, nil)
		entered, release := make(chan struct{}, 1), make(chan struct{})
		a.onSend = func(envelope *protocol.Envelope, destinationId connect.Id) {
			if envelope.Type == uint32(protocol.MessageType_ERROR) {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-release
			}
		}
		t.Cleanup(func() { close(release) })
		opened, _ := testStreamOpen(t, b, a, testStreamAccepting(t, a, testStreamTarget), nil)
		lost := opened.StreamId() - 2
		var session *testRpcPendingSession
		if full {
			refuse := func() {
				a.subprotocol.offerReply(refusalReply(b.clientId, connect.TransferKey{}, 1, 0, protocol.ErrorCode_ERR_UNIMPLEMENTED))
			}
			refuse()
			testAwait(t, entered, "refusal the queue's sender waits on")
			for range cap(a.subprotocol.replies) {
				refuse()
			}
		} else {
			session = a.holdSession(b.clientId)
		}
		waitCount, _ := a.clock.waitCount.Get()
		retryTime := a.clock.Now().Add(a.settings.CallSendRetryInterval)
		testStreamLateFrame(t, b, a, lost, protocol.MessageType_STREAM_WINDOW, &protocol.StreamWindow{MaxOffset: 1})
		guard := time.After(testSubprotocolAwaitTimeout)
		for {
			set, changed := a.clock.waitAt(waitCount, retryTime)
			if set {
				break
			}
			select {
			case <-changed:
			case <-guard:
				t.Fatalf("queue full %t: the answer never goes again", full)
			}
		}
		if testStreamResetTo(a, lost) {
			t.Errorf("queue full %t: the answer went at once", full)
		}
		if session != nil {
			session.establish()
		}
		a.clock.Advance(a.settings.CallSendRetryInterval)
		testAwaitSent(t, a, func([]*protocol.Envelope) bool {
			return testStreamResetTo(a, lost)
		})
	}
}
