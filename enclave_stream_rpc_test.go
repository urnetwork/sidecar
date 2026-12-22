//go:build !ios_extension && !sidecar_http && !js

// Exercise the fixed-size relay and the negotiated SSH origin using the
// same RPC framing as the guest and the host.
package sidecar

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// A synthetic SSH application channel. Through the guest's real RPC
// codec, one write may occupy multiple fixed-size transport records.
type enclaveStreamRpcLink struct {
	t      *testing.T
	ctx    context.Context
	clock  *harnessTestClock
	writer *enclaveStreamWriter
	count  int
	io.Reader
}

func (self *enclaveStreamRpcLink) Header() *HarnessAttachHeader { return testHarnessPersonHeader() }
func (self *enclaveStreamRpcLink) Close() error                 { return nil }
func (self *enclaveStreamRpcLink) Write(data []byte) (int, error) {
	return self.writeHarnessEvent(data, nil)
}

// Drive writes one synthetic tick at a time. This fixture contains fewer
// than one group before the first message begins.
func (self *enclaveStreamRpcLink) writeHarnessEvent(data []byte, event *HarnessEvent) (int, error) {
	self.t.Helper()
	pending := enclaveStreamEvent(data, event)
	testEnclaveStreamSubmit(self.t, self.ctx, self.writer, pending)
	width := enclaveRecordSize - enclaveRecordHeader
	for n := 0; n < len(data); n += width {
		if self.count > 0 {
			testEnclaveStreamTick(self.t, self.ctx, self.clock)
		}
		self.count++
	}
	select {
	case <-pending.done:
	case <-self.ctx.Done():
		self.t.Fatal(self.ctx.Err())
	}
	return pending.sent, pending.err
}

// Measure the last *complete* record the phone has received when its
// codec reconstructs an event, including any preceding status envelope.
type enclaveStreamRpcArrival struct {
	relay    *enclaveStreamCapture
	received int
}

func (self *enclaveStreamRpcArrival) Read(data []byte) (int, error) {
	if self.received == len(self.relay.frames) {
		return 0, io.EOF
	}
	if len(data) != enclaveRecordSize {
		return 0, io.ErrShortBuffer
	}
	n := copy(data, self.relay.frames[self.received])
	self.received++
	return n, nil
}

// TEE-13 on a clock. The signed target's preceding grouped response
// spans two records. A one-word message is the same size on the relay as
// each record of a longer one. The receiver must reconstruct the first
// token by the unshaped fifth-token time, including all RPC framing.
func TestEnclaveStreamFirstTokenAtReceiver(t *testing.T) {
	if enclaveStreamOrigin(false) != "origin@ur.io" || enclaveStreamOrigin(true) != "origin-shaped-v1@ur.io" {
		t.Fatal("incorrect enclave negotiation")
	}
	for _, tokens := range [][]string{{"Yes"}, {"First", "second", "third", "fourth", "fifth", "finish"}} {
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		clock := newHarnessTestClock()
		relay := &enclaveStreamCapture{clock: clock}
		source := &enclaveStreamRpcLink{ctx: ctx, t: t, clock: clock, writer: newEnclaveStreamWriter(ctx, clock, relay, func() bool { return true }, nil)}
		guest := NewHarnessRpcCodec(source, HarnessRpcReceiver, nil)
		before := clock.Now()
		unshapedFifth := before.Add(4 * 20 * time.Millisecond)
		reply, err := NewHarnessRpcSuccess("1", HarnessRpcPrompt, map[string]string{"disposition": "started", "details": strings.Repeat("x", 1024)})
		if err != nil || guest.WriteResponse(reply) != nil || source.count != 2 {
			t.Fatal("missing multi-record reply")
		}
		agent := NewId().String()
		seq := uint64(0)
		send := func(event *HarnessEvent) {
			t.Helper()
			seq++
			event.Agent, event.Seq = agent, seq
			if err := guest.WriteEvent(event); err != nil {
				t.Fatal(err)
			}
		}
		send(NewHarnessMessageStartEvent(NewHarnessPiAssistantMessage(&HarnessPiAssistant{})))
		for _, word := range tokens {
			send(NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: HarnessAssistantEventTextDelta, Delta: word}))
		}
		send(NewHarnessMessageEndEvent(NewHarnessPiAssistantMessage(&HarnessPiAssistant{})))
		finish := &enclaveStreamWrite{finish: true}
		testEnclaveStreamSubmit(t, ctx, source.writer, finish)
		for n := source.count; n%enclaveRecordGroup != 0; n++ {
			testEnclaveStreamTick(t, ctx, clock)
		}
		select {
		case <-finish.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		cancel()
		if finish.err != nil || len(relay.frames)%enclaveRecordGroup != 0 {
			t.Fatal("unpadded total")
		}
		for _, frame := range relay.frames {
			if len(frame) != 1024 {
				t.Fatal("changed record size")
			}
		}
		arrival := &enclaveStreamRpcArrival{relay: relay}
		reader := &enclaveStreamReader{source: arrival}
		phone := NewHarnessRpcCodec(&enclaveStreamRpcLink{Reader: reader}, HarnessRpcCaller, nil)
		if response, _, err := phone.ReadRecord(); err != nil || response == nil || response.Id != "1" {
			t.Fatal("lost preceding reply")
		}
		if _, event, err := phone.ReadRecord(); err != nil || event == nil || event.Type != HarnessEventMessageStart {
			t.Fatal("lost message start")
		}
		for i, word := range tokens {
			_, event, err := phone.ReadRecord()
			if err != nil || event == nil || event.AssistantMessageEvent() == nil || event.AssistantMessageEvent().Delta != word {
				t.Fatal("lost text")
			}
			if i == 0 && relay.times[arrival.received-1].After(unshapedFifth) {
				t.Fatal("first token arrived after the unshaped fifth")
			}
		}
		if _, event, err := phone.ReadRecord(); err != nil || event == nil || event.Type != HarnessEventMessageEnd {
			t.Fatal("lost message end")
		}
		if remaining, err := io.ReadAll(reader); err != nil || !bytes.Equal(remaining, nil) {
			t.Fatal("unconsumed data")
		}
	}
}
