//go:build !sidecar_http && !js

package sidecar

// §6.5's Hello row under double signatures (owner decision 821; sig-hello-size): a Hello or HelloResult of up to
// 10,240 B rides at most three envelopes, a longer one refuses, and a peer with no Hello holds one partial Hello for
// at most 10 s, its own and no other peer's.

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// body with an unknown field appended that brings it to byteCount, which every reader skips.
func testPaddedHelloBody(t testing.TB, body []byte, byteCount int) []byte {
	t.Helper()
	header := protowire.AppendTag(nil, 1000, protowire.BytesType)
	padByteCount := byteCount - len(body) - len(header) - protowire.SizeVarint(uint64(byteCount))
	padded := protowire.AppendBytes(append(append([]byte{}, body...), header...), make([]byte, padByteCount))
	if len(padded) != byteCount {
		t.Fatalf("padded to %d B, want %d", len(padded), byteCount)
	}
	return padded
}

// from's Hello to to, padded to byteCount and cut as a sender cuts it, under requestId.
func testChunkedHello(t testing.TB, from *testRpcSide, to *testRpcSide, requestId uint64, byteCount int) []*protocol.Envelope {
	t.Helper()
	body, err := proto.Marshal(from.subprotocol.ownHelloFields(to.clientId).hello())
	if err != nil {
		t.Fatal(err)
	}
	envelopes, err := chunkBody(&protocol.Envelope{
		Version:   WireVersionMajor,
		Type:      uint32(protocol.MessageType_HELLO),
		RequestId: requestId,
		TimeoutMs: uint32(from.settings.DefaultCallTimeout / time.Millisecond),
	}, testPaddedHelloBody(t, body, byteCount))
	if err != nil {
		t.Fatal(err)
	}
	return envelopes
}

// Hands to each envelope as from's frames arrive.
func testReceiveFrom(from *testRpcSide, to *testRpcSide, envelopes ...*protocol.Envelope) {
	for _, envelope := range envelopes {
		to.subprotocol.receive(connect.SourceId(from.clientId), envelope, from.peerTo(to))
	}
}

// Blocks until side's reassembler holds want groups.
func testAwaitGroupCount(side *testRpcSide, want int) {
	for {
		groupCount, notify := side.subprotocol.reassembler.groupCount.Get()
		if groupCount == want {
			return
		}
		<-notify
	}
}

// Blocks until side has sent count envelopes, and returns them.
func testAwaitSentCount(side *testRpcSide, count int) []*protocol.Envelope {
	for {
		sentCount, notify := side.sentCount.Get()
		if count <= sentCount {
			return side.sent()
		}
		<-notify
	}
}

// Blocks until side has sent count messages, a chunked one counted once, at its first chunk, as a HelloResult under the
// double-signed binding goes in two envelopes (owner decision 821), and returns each message's first envelope in order.
func testAwaitSentMessageCount(side *testRpcSide, count int) []*protocol.Envelope {
	for {
		_, notify := side.sentCount.Get()
		messages := []*protocol.Envelope{}
		for _, envelope := range side.sent() {
			if envelope.GetChunk().GetIndex() == 0 {
				messages = append(messages, envelope)
			}
		}
		if count <= len(messages) {
			return messages
		}
		<-notify
	}
}

// The Error code of a refusal envelope.
func testRefusalCode(t testing.TB, envelope *protocol.Envelope) protocol.ErrorCode {
	t.Helper()
	if envelope.Type != uint32(protocol.MessageType_ERROR) {
		t.Fatalf("type %d, not an Error", envelope.Type)
	}
	refusal := &protocol.Error{}
	if err := proto.Unmarshal(envelope.Body, refusal); err != nil {
		t.Fatal(err)
	}
	return protocol.ErrorCode(refusal.Code)
}

func TestHelloSizeSettingsAreSection65s(t *testing.T) {
	settings := DefaultSidecarProtocolSettings()
	if settings.HelloMaxBodyByteCount != 10240 || settings.HelloPartialTimeout != 10*time.Second {
		t.Fatalf("Hello %d B, partial %s", settings.HelloMaxBodyByteCount, settings.HelloPartialTimeout)
	}
	// at most three envelopes
	if _, _, chunkCount := chunkLayout(settings.HelloMaxBodyByteCount); chunkCount != 3 {
		t.Fatalf("%d envelopes", chunkCount)
	}
	for _, edit := range []func(settings *SidecarProtocolSettings){
		func(settings *SidecarProtocolSettings) { settings.HelloMaxBodyByteCount = MaxEnvelopeBodyByteCount },
		func(settings *SidecarProtocolSettings) {
			settings.HelloMaxBodyByteCount = settings.ReassemblyMaxBodyByteCount + 1
		},
		func(settings *SidecarProtocolSettings) { settings.HelloPartialTimeout = 0 },
	} {
		settings := DefaultSidecarProtocolSettings()
		edit(settings)
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("validate = %v", err)
		}
	}
}

// A Hello and its HelloResult of about 9.1 KB each, three envelopes apiece, open both gates as a Hello in one piece
// does (TestHelloOpensBothGates).
func TestChunkedHelloAndHelloResultVerify(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	chunkedCount := map[protocol.MessageType]int{}
	a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		messageType := protocol.MessageType(envelope.Type)
		if envelope.Chunk != nil || (messageType != protocol.MessageType_HELLO && messageType != protocol.MessageType_HELLO_RESULT) {
			return envelope
		}
		// what a double-signed binding and session proof make of it: three envelopes
		envelopes, err := chunkBody(envelope, testPaddedHelloBody(t, envelope.Body, 9100))
		if err != nil || len(envelopes) != 3 {
			t.Errorf("%d envelopes, err %v", len(envelopes), err)
			return envelope
		}
		chunkedCount[messageType] += 1
		testReceiveFrom(from, to, envelopes...)
		return nil
	})
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if chunkedCount[protocol.MessageType_HELLO] != 1 || chunkedCount[protocol.MessageType_HELLO_RESULT] != 1 {
		t.Fatalf("chunked %v", chunkedCount)
	}
	if !a.subprotocol.peerVerified(b.clientId) || !b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("a gate stayed closed")
	}
	testAwaitGroupCount(a, 0)
	testAwaitGroupCount(b, 0)
}

// The sender's half: a HelloResult past one envelope's body goes as chunks a peer rebuilds.
func TestLongHelloResultIsSentChunked(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	// a receives nothing, so its sends are what is checked
	a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		return nil
	})
	body := testPaddedHelloBody(t, nil, 10240)
	a.subprotocol.sendReplyWithin(subprotocolReply{
		destinationId: b.clientId,
		messageType:   protocol.MessageType_HELLO_RESULT,
		requestId:     7,
		body:          body,
	}, 0)
	sent := a.sent()
	if len(sent) != 3 {
		t.Fatalf("%d envelopes", len(sent))
	}
	reassembly := newDefaultTestReassembly(t)
	whole := reassembly.offerAll(t, Id(a.clientId), sent)
	if whole.Type != uint32(protocol.MessageType_HELLO_RESULT) || whole.Flags != EnvelopeFlagResponse || whole.RequestId != 7 || string(whole.Body) != string(body) {
		t.Fatalf("rebuilt type %d flags %d request %d, %d B", whole.Type, whole.Flags, whole.RequestId, len(whole.Body))
	}
	if stats := a.subprotocol.Stats(); stats.ReplySentCount != 1 || stats.ReplyFailedCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// A Hello past 10,240 B refuses both ways: the receiver answers TOO_LARGE at its first chunk and opens nothing, and a
// sender whose own Hello is past the limit sends nothing.
func TestTooBigHelloRefuses(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	b.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		return nil
	})
	envelopes := testChunkedHello(t, a, b, 11, int(b.settings.HelloMaxBodyByteCount)+1)
	if len(envelopes) != 3 {
		t.Fatalf("%d envelopes", len(envelopes))
	}
	testReceiveFrom(a, b, envelopes...)
	sent := testAwaitSentCount(b, 1)
	if len(sent) != 1 || sent[0].RequestId != 11 || testRefusalCode(t, sent[0]) != protocol.ErrorCode_ERR_TOO_LARGE {
		t.Fatalf("answered %d envelopes", len(sent))
	}
	testAwaitGroupCount(b, 0)
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("the gate opened")
	}

	// the limit is the settings field's, so a Hello this side holds past it never leaves
	a.settings.HelloMaxBodyByteCount = 64
	err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, ok := SubprotocolErrorCode(err); !ok || code != protocol.ErrorCode_ERR_TOO_LARGE {
		t.Fatalf("EnsureHello = %v", err)
	}
	if sentCount := len(a.sent()); sentCount != 0 {
		t.Fatalf("%d envelopes sent", sentCount)
	}
}

// A peer with no Hello holds one partial Hello for 10 s from its first chunk, then it is dropped, though reassembly's
// own idle timeout is 30 s; the rest of it then finds nothing and opens nothing.
func TestPartialHelloFromAPeerWithNoHelloIsDroppedAt10s(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	b.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		return nil
	})
	if b.settings.ReassemblyIdleTimeout <= b.settings.HelloPartialTimeout {
		t.Fatal("the idle timeout would drop it first")
	}
	envelopes := testChunkedHello(t, a, b, 21, 9100)
	waitCount := b.clock.waitCount.Value()
	holdTime := b.clock.Now().Add(b.settings.HelloPartialTimeout)
	testReceiveFrom(a, b, envelopes[0])
	testAwaitGroupCount(b, 1)
	if held := b.subprotocol.budget.currentUsage().reassemblyByteCount; held != 9100 {
		t.Fatalf("holds %d B", held)
	}
	// the reassembler sleeps to the hold, not to the idle timeout
	for {
		set, notify := b.clock.waitAt(waitCount, holdTime)
		if set {
			break
		}
		<-notify
	}
	b.clock.Advance(b.settings.HelloPartialTimeout - time.Nanosecond)
	if groupCount := b.subprotocol.reassembler.groupCount.Value(); groupCount != 1 {
		t.Fatalf("%d groups before 10 s", groupCount)
	}
	b.clock.Advance(time.Nanosecond)
	testAwaitGroupCount(b, 0)
	if held := b.subprotocol.budget.currentUsage().reassemblyByteCount; held != 0 {
		t.Fatalf("holds %d B", held)
	}
	if stats := b.subprotocol.reassembler.currentStats(); stats.expiredCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
	testReceiveFrom(a, b, envelopes[1:]...)
	if b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("the gate opened on the rest of a dropped Hello")
	}
}

// Each peer with no Hello holds its own partial Hello: a fresh one from a peer replaces only that peer's, and the
// other peer's stays held and then verifies.
func TestTwoPeersDoNotShareAPartialHello(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	c := pair.add(nil, nil)
	b := pair.add(nil, nil)
	b.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		return nil
	})
	fromA := testChunkedHello(t, a, b, 31, 9100)
	fromC := testChunkedHello(t, c, b, 41, 8000)
	testReceiveFrom(a, b, fromA[0])
	testReceiveFrom(c, b, fromC[0])
	testAwaitGroupCount(b, 2)

	// a's second Hello replaces its first and verifies; c's partial Hello is untouched
	againFromA := testChunkedHello(t, a, b, 32, 9000)
	testReceiveFrom(a, b, againFromA...)
	sent := testAwaitSentMessageCount(b, 1)
	if sent[0].Type != uint32(protocol.MessageType_HELLO_RESULT) || sent[0].RequestId != 32 {
		t.Fatalf("answered type %d request %d", sent[0].Type, sent[0].RequestId)
	}
	if !b.subprotocol.peerVerified(a.clientId) {
		t.Fatal("a's Hello did not verify")
	}
	testAwaitGroupCount(b, 1)
	if held := b.subprotocol.budget.currentUsage().reassemblyByteCount; held != 8000 {
		t.Fatalf("holds %d B, not c's one partial Hello", held)
	}
	testReceiveFrom(c, b, fromC[1:]...)
	sent = testAwaitSentMessageCount(b, 2)
	if sent[1].Type != uint32(protocol.MessageType_HELLO_RESULT) || sent[1].RequestId != 41 {
		t.Fatalf("answered type %d request %d", sent[1].Type, sent[1].RequestId)
	}
	testAwaitGroupCount(b, 0)
	if !b.subprotocol.peerVerified(c.clientId) {
		t.Fatal("c's Hello did not verify")
	}
}
