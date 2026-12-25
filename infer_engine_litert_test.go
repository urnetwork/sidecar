//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http

package sidecar

// The binding's calls on one conversation (infer_engine_litert.go), over a stand-in of the C API that fails where two of
// them overlap: engine.h's threading model has a handle take one call at a time.

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// The C API's functions that a conversation calls, on one handle.
type testInferLiteRtApi struct {
	t *testing.T
	// the calls on the handle now, and its cancels
	busy    atomic.Int32
	cancels atomic.Int32
	// run inside the send, nil for nothing
	sending func()
}

// Runs one call on the handle.
func (self *testInferLiteRtApi) on(name string, call func()) int32 {
	if self.busy.Add(1) != 1 {
		self.t.Errorf("%s overlaps another call on its conversation", name)
	}
	defer self.busy.Add(-1)
	// long enough for a call that doesn't wait to meet it
	time.Sleep(time.Millisecond)
	if call != nil {
		call()
	}
	return inferEngineLiteRtStatusOk
}

// A conversation over self, and its backend.
func (self *testInferLiteRtApi) conversation() (*inferEngineLiteRtConversation, *inferEngineLiteRt) {
	api := &inferEngineLiteRtApi{
		optionalArgsCreate: func(out *uintptr) int32 { return inferEngineLiteRtStatusOk },
		optionalArgsDelete: func(args uintptr) {},
		conversationSendStream: func(conversation uintptr, messageJson string, extraContext uintptr, args uintptr, callback uintptr, callbackData uintptr) int32 {
			return self.on("the send", self.sending)
		},
		conversationCancel: func(conversation uintptr) int32 {
			self.cancels.Add(1)
			return self.on("a cancel", nil)
		},
		conversationGetTokenCount: func(conversation uintptr, out *uintptr) int32 {
			return self.on("the token count", nil)
		},
		chunkGetText:          func(chunk uintptr, out **byte) int32 { return inferEngineLiteRtStatusOk },
		chunkGetError:         func(chunk uintptr, out **byte) int32 { return inferEngineLiteRtStatusOk },
		chunkGetFinishReason:  func(chunk uintptr, out **byte) int32 { return inferEngineLiteRtStatusOk },
		chunkGetExecutorStats: func(chunk uintptr, out **byte) int32 { return inferEngineLiteRtStatusOk },
		chunkIsFinal: func(chunk uintptr, out *bool) int32 {
			*out = true
			return inferEngineLiteRtStatusOk
		},
		lastErrorMessage: func() string { return "" },
	}
	backend := newInferEngineLiteRt()
	backend.api = api
	return &inferEngineLiteRtConversation{model: &inferEngineLiteRtModel{backend: backend, api: api}, conversation: 1}, backend
}

// A cancel under the send, before it and after the answer never meets another call on the conversation. One under the
// send reaches the stream once it is there; one before sends nothing; one after touches nothing.
func TestInferLiteRtCancelMeetsNoOtherCall(t *testing.T) {
	const streamKey, finalChunk = 1, 1
	t.Log("under the send")
	{
		api := &testInferLiteRtApi{t: t}
		conversation, backend := api.conversation()
		canceled := make(chan struct{})
		api.sending = func() {
			go func() {
				defer close(canceled)
				conversation.cancel()
				// the library ends a canceled stream with a final chunk
				backend.chunk(streamKey, finalChunk)
			}()
			// the cancel is asked for while the send still runs, and waits for it
			testAwaitParked(t, "sync.Mutex.Lock", "(*inferEngineLiteRtConversation).cancel(")
		}
		if _, err := conversation.send([]byte("{}"), &inferEngineSendArgs{}, nil); !errors.Is(err, errInferEngineCanceled) {
			t.Fatalf("the send answered %v", err)
		}
		<-canceled
		if count := api.cancels.Load(); count != 1 {
			t.Fatalf("the library was told to stop %d times", count)
		}
	}
	t.Log("before the send")
	{
		api := &testInferLiteRtApi{t: t}
		conversation, backend := api.conversation()
		api.sending = func() { t.Error("a stopped call was sent") }
		conversation.cancel()
		if _, err := conversation.send([]byte("{}"), &inferEngineSendArgs{}, nil); !errors.Is(err, errInferEngineCanceled) {
			t.Fatalf("the send answered %v", err)
		}
		if len(backend.streams) != 0 || api.cancels.Load() != 0 {
			t.Fatalf("%d streams left, %d cancels", len(backend.streams), api.cancels.Load())
		}
	}
	t.Log("after the answer")
	{
		api := &testInferLiteRtApi{t: t}
		conversation, backend := api.conversation()
		api.sending = func() { go backend.chunk(streamKey, finalChunk) }
		if _, err := conversation.send([]byte("{}"), &inferEngineSendArgs{}, nil); err != nil {
			t.Fatal(err)
		}
		conversation.cancel()
		if count := api.cancels.Load(); count != 0 {
			t.Fatalf("a finished stream was told to stop %d times", count)
		}
	}
}

// An answer that doesn't read ends its call only after the library ended the stream, which it is told to: the caller
// deletes the conversation then.
func TestInferLiteRtUnreadAnswerEndsItsStream(t *testing.T) {
	const streamKey, brokenChunk, finalChunk = 1, 1, 2
	api := &testInferLiteRtApi{t: t}
	conversation, backend := api.conversation()
	text := []byte("{\x00")
	backend.api.chunkGetText = func(chunk uintptr, out **byte) int32 {
		if chunk == brokenChunk {
			*out = &text[0]
		}
		return inferEngineLiteRtStatusOk
	}
	backend.api.chunkIsFinal = func(chunk uintptr, out *bool) int32 {
		*out = chunk == finalChunk
		return inferEngineLiteRtStatusOk
	}
	canceled := make(chan struct{})
	backend.api.conversationCancel = func(conversation uintptr) int32 {
		close(canceled)
		return inferEngineLiteRtStatusOk
	}
	var ended atomic.Bool
	api.sending = func() {
		go func() {
			// what still comes before the stream stops is dropped
			backend.chunk(streamKey, brokenChunk)
			backend.chunk(streamKey, brokenChunk)
			<-canceled
			ended.Store(true)
			backend.chunk(streamKey, finalChunk)
		}()
	}
	_, err := conversation.send([]byte("{}"), &inferEngineSendArgs{}, func(chunk *inferEngineChunk) { t.Error("a chunk that doesn't read was answered") })
	if err == nil || errors.Is(err, errInferEngineCanceled) {
		t.Fatalf("the send answered %v", err)
	}
	if !ended.Load() || len(backend.streams) != 0 {
		t.Fatalf("the send answered while the stream ran, %d streams left", len(backend.streams))
	}
}
