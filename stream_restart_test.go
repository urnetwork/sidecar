//go:build !sidecar_http && !js

// Streams with a peer that restarted (stream_restart.go): whoever only waits on one reads its end as the restarted
// peer comes back, whichever side opened it; a peer that kept the stream is asked at no loss; and only a stream the
// dispatcher never held is answered so, never one that ended there.

package sidecar

import (
	"errors"
	"testing"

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
// either side's ids, is answered with one PEER_TIMEOUT that names no final size.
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
		body, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.send(a.clientId, &protocol.Envelope{
			Version: WireVersionMajor, Type: uint32(messageType), Flags: EnvelopeFlagNoReply, StreamId: streamId, Body: body,
		}, nil, 0); err != nil {
			t.Fatal(err)
		}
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
		want = append(want, streamId, streamId, streamId, streamId)
	}
	testAwaitSent(t, a, func([]*protocol.Envelope) bool {
		return resets+len(want) <= len(testSentOfType(a, protocol.MessageType_STREAM_RESET))
	})
	got := testSentOfType(a, protocol.MessageType_STREAM_RESET)[resets:]
	if len(got) != len(want) {
		t.Fatalf("%d resets, want %d", len(got), len(want))
	}
	for i, envelope := range got {
		reset := &protocol.StreamReset{}
		if err := proto.Unmarshal(envelope.Body, reset); err != nil {
			t.Fatal(err)
		}
		if envelope.StreamId != want[i] || envelope.Flags != EnvelopeFlagNoReply ||
			reset.Code != uint32(protocol.StreamResetCode_RST_PEER_TIMEOUT) || reset.FinalOffset != streamFinalOffsetUnknown {
			t.Errorf("answer %d: stream %d, flags %d, %v; want stream %d", i, envelope.StreamId, envelope.Flags, reset, want[i])
		}
	}
}
