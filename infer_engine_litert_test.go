//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http

package sidecar

// The binding's calls on one conversation (infer_engine_litert.go), over a stand-in of the C API that fails where two of
// them overlap: engine.h's threading model has a handle take one call at a time.

import (
	"encoding/json"
	"errors"
	"slices"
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

// A stand-in of the library's conversations, their copies and the context that the engine has loaded, as v0.21.0 has them:
// the copies of a conversation share what they have read, a call on a conversation loads its context, and loading one that
// has read nothing clears what it shares, unless that is loaded already.
type testInferLiteRtCopies struct {
	t *testing.T
	// each conversation's shared text, by its handle, the texts by their number, and what each conversation has read
	shared map[uintptr]int
	texts  []string
	read   map[uintptr]string
	loaded int
	next   uintptr
	// what the engine really read, message by message, and the conversations that were deleted
	reads   []string
	deleted []uintptr
	// the engine's text around a message, and what comes before it for conversations with earlier turns
	before string
	after  string
	turns  string
}

// Loads conversation's context.
func (self *testInferLiteRtCopies) load(conversation uintptr) {
	if shared := self.shared[conversation]; shared != self.loaded {
		self.loaded = shared
		if self.read[conversation] == "" {
			self.texts[shared] = ""
		}
	}
}

// A model over the stand-in, whose sends end at once.
func (self *testInferLiteRtCopies) model() *inferEngineLiteRtModel {
	ok := func() int32 { return inferEngineLiteRtStatusOk }
	backend := newInferEngineLiteRt()
	rendered := []byte{}
	turns := map[uintptr]string{}
	configTurns := ""
	text := func(messageJson string) string {
		message := &inferEngineMessage{}
		if err := json.Unmarshal([]byte(messageJson), message); err != nil {
			self.t.Error(err)
		}
		text := ""
		for _, part := range message.Content {
			text += part.Text
		}
		return text
	}
	api := &inferEngineLiteRtApi{
		thinkingConfigCreate:          func(out *uintptr) int32 { return ok() },
		thinkingConfigSetEnable:       func(config uintptr, enable bool) int32 { return ok() },
		thinkingConfigDelete:          func(config uintptr) {},
		conversationConfigCreate:      func(out *uintptr) int32 { configTurns = ""; return ok() },
		conversationConfigDelete:      func(config uintptr) {},
		conversationConfigSetSystem:   func(config uintptr, contentJson string) int32 { return ok() },
		conversationConfigSetTools:    func(config uintptr, toolsJson string) int32 { return ok() },
		conversationConfigSetDecoding: func(config uintptr, enable bool) int32 { return ok() },
		conversationConfigSetThinking: func(config uintptr, thinkingConfig uintptr) int32 { return ok() },
		conversationConfigSetMessages: func(config uintptr, messagesJson string) int32 { configTurns = self.turns; return ok() },
		conversationCreate: func(engine uintptr, config uintptr, out *uintptr) int32 {
			self.next += 1
			*out = self.next
			self.shared[*out] = len(self.texts)
			self.texts = append(self.texts, "")
			turns[*out] = configTurns
			return ok()
		},
		conversationDelete: func(conversation uintptr) { self.deleted = append(self.deleted, conversation) },
		conversationClone: func(conversation uintptr, out *uintptr) int32 {
			self.next += 1
			*out = self.next
			self.shared[*out], self.read[*out] = self.shared[conversation], self.read[conversation]
			return ok()
		},
		conversationRender: func(conversation uintptr, messageJson string, out **byte) int32 {
			rendered = append([]byte(self.before+turns[conversation]+text(messageJson)+self.after), 0)
			*out = &rendered[0]
			return ok()
		},
		conversationGetTokenCount: func(conversation uintptr, out *uintptr) int32 {
			self.load(conversation)
			*out = uintptr(len(self.read[conversation]))
			return ok()
		},
		conversationSendStream: func(conversation uintptr, messageJson string, extraContext uintptr, args uintptr, callback uintptr, callbackData uintptr) int32 {
			self.load(conversation)
			whole := self.read[conversation] + self.before + text(messageJson) + self.after
			shared := self.texts[self.loaded]
			same := 0
			for same < min(len(shared), len(whole)) && shared[same] == whole[same] {
				same += 1
			}
			self.reads = append(self.reads, whole[same:])
			if len(self.read[conversation]) < len(shared) {
				// the others keep what they share
				self.shared[conversation], self.loaded = len(self.texts), len(self.texts)
				self.texts = append(self.texts, "")
			}
			self.texts[self.loaded], self.read[conversation] = whole, whole
			go backend.chunk(callbackData, 1)
			return ok()
		},
		optionalArgsCreate:        func(out *uintptr) int32 { return ok() },
		optionalArgsSetMaxOutput:  func(args uintptr, maxOutputTokens int32) int32 { return ok() },
		optionalArgsSetToolChoice: func(args uintptr, toolChoiceJson string) int32 { return ok() },
		optionalArgsDelete:        func(args uintptr) {},
		chunkGetText:              func(chunk uintptr, out **byte) int32 { return ok() },
		chunkGetError:             func(chunk uintptr, out **byte) int32 { return ok() },
		chunkGetFinishReason:      func(chunk uintptr, out **byte) int32 { return ok() },
		chunkGetExecutorStats:     func(chunk uintptr, out **byte) int32 { return ok() },
		chunkIsFinal: func(chunk uintptr, out *bool) int32 {
			*out = true
			return ok()
		},
		lastErrorMessage: func() string { return "" },
	}
	backend.api = api
	return &inferEngineLiteRtModel{backend: backend, api: api}
}

// Each copy of an opening reads only its own messages, the first, the second after another agent went on for a turn, and
// one after another opening was read, while a conversation of its own reads all. The library loses the opening where a
// copy's context is loaded before the reader's.
func TestInferLiteRtCopiesReadOnlyTheirOwn(t *testing.T) {
	library := &testInferLiteRtCopies{t: t, shared: map[uintptr]int{}, read: map[uintptr]string{}, before: "<rules><user>", after: "<model>", loaded: -1}
	model := library.model()
	config := &inferEngineConversationConfig{System: "rules", Tools: json.RawMessage("[]"), Mode: inferEngineModeTools}
	message := func(text string) json.RawMessage {
		message, err := inferEngineLiteRtUserMessage(text)
		if err != nil {
			t.Fatal(err)
		}
		return message
	}
	send := func(conversation inferEngineConversation, text string) *InferUsage {
		usage, err := conversation.send(message(text), &inferEngineSendArgs{}, func(chunk *inferEngineChunk) {})
		if err != nil {
			t.Fatal(err)
		}
		return usage
	}
	opening, err := model.opening(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opening.copy(config); err == nil {
		t.Error("an opening that was not read was copied")
	}
	if err := opening.read(); err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{"one", "two", "three"} {
		conversation, err := opening.copy(config)
		if err != nil {
			t.Fatal(err)
		}
		// the first is made in the call that read the opening
		if usage := send(conversation, text); (usage.CachedTokens == 0) != (i == 0) {
			t.Errorf("copy %d says that it reused %d tokens", i, usage.CachedTokens)
		}
		if i == 0 {
			send(conversation, "more")
		}
		conversation.close()
		if i == 1 {
			other, err := model.opening(&inferEngineConversationConfig{System: "other", Mode: inferEngineModePlain})
			if err != nil {
				t.Fatal(err)
			}
			if err := other.read(); err != nil {
				t.Fatal(err)
			}
		}
	}
	whole := library.before + library.after
	want := []string{whole, "one<model>", library.before + "more<model>", "two<model>", whole, "three<model>"}
	if !slices.Equal(library.reads, want) {
		t.Errorf("the engine read %q, want %q", library.reads, want)
	}
	opening.close()
	if count := len(library.deleted); count != 5 {
		t.Errorf("%d conversations were deleted, want three copies and the opening's two", count)
	}
}

// An agent's earlier turns go into its first message where the model then reads the same text to the byte, and nowhere
// else: a template that puts them elsewhere, or a picture, leaves the conversation to be opened the plain way.
func TestInferLiteRtFirstMessageHoldsTheTurns(t *testing.T) {
	library := &testInferLiteRtCopies{t: t, shared: map[uintptr]int{}, read: map[uintptr]string{}, before: "<rules><user>", after: "<model>", turns: "be brief<end><user>"}
	model := library.model()
	config := &inferEngineConversationConfig{System: "rules", Mode: inferEngineModePlain}
	opening, err := model.opening(config)
	if err != nil {
		t.Fatal(err)
	}
	defer opening.close()
	last, err := inferEngineLiteRtUserMessage("hello")
	if err != nil {
		t.Fatal(err)
	}
	if first, err := opening.first(config, last); err != nil || string(first) != string(last) {
		t.Errorf("a message without earlier turns became %s, %v", first, err)
	}
	config.History = json.RawMessage(`[{"role":"user","content":[{"type":"text","text":"be brief"}]}]`)
	first, err := opening.first(config, last)
	if err != nil {
		t.Fatal(err)
	}
	sent := &inferEngineMessage{}
	if err := json.Unmarshal(first, sent); err != nil || len(sent.Content) != 1 || sent.Content[0].Text != "be brief<end><user>hello" {
		t.Errorf("the first message is %s, %v", first, err)
	}
	config.History = json.RawMessage(`[{"role":"user","content":[{"type":"image","blob":"AA=="}]}]`)
	if _, err := opening.first(config, last); !errors.Is(err, errInferEngineOpeningUnfit) {
		t.Errorf("a picture answered %v", err)
	}
	config.History = json.RawMessage(`[]`)
	library.before = "<other rules><user>"
	if _, err := opening.first(config, last); !errors.Is(err, errInferEngineOpeningUnfit) {
		t.Errorf("a text that starts otherwise answered %v", err)
	}
}

// Several turns of the person's go to a conversation as one message, which the model reads as it reads them. A turn of a
// tool's or a picture, or a text that would be read otherwise, makes none.
func TestInferLiteRtJoinsThePersonsTurns(t *testing.T) {
	library := &testInferLiteRtCopies{t: t, shared: map[uintptr]int{}, read: map[uintptr]string{}, before: "<user>", after: "<model>", turns: "it is Monday<end><user>"}
	model := library.model()
	conversation, err := model.create(&inferEngineConversationConfig{System: "rules", Mode: inferEngineModePlain})
	if err != nil {
		t.Fatal(err)
	}
	turns := []*inferEngineMessage{inferEngineLiteRtUserTurn("it is Monday"), inferEngineLiteRtUserTurn("and now?")}
	message, err := conversation.joined(turns)
	if err != nil {
		t.Fatal(err)
	}
	joined := &inferEngineMessage{}
	if err := json.Unmarshal(message, joined); err != nil || len(joined.Content) != 1 || joined.Content[0].Text != "it is Monday<end><user>and now?" {
		t.Errorf("the turns are the message %s, %v", message, err)
	}
	if count := len(library.deleted); count != 2 {
		t.Errorf("%d of the two conversations that only rendered are gone", count)
	}
	response := "alpha"
	for name, other := range map[string]*inferEngineMessage{
		"a tool's turn": {Role: string(InferRoleTool), Content: []*inferEngineContentPart{{Name: "read", Response: &response}}},
		"a picture":     {Role: string(InferRoleUser), Content: []*inferEngineContentPart{{Type: "image", Blob: "AA=="}}},
	} {
		if _, err := conversation.joined([]*inferEngineMessage{other, turns[1]}); !errors.Is(err, errInferEngineTurnsUnfit) {
			t.Errorf("%s answered %v", name, err)
		}
	}
	render, otherwise := model.api.conversationRender, []byte("<user>otherwise<model>\x00")
	model.api.conversationRender = func(handle uintptr, messageJson string, out **byte) int32 {
		if handle == conversation.conversation {
			*out = &otherwise[0]
			return inferEngineLiteRtStatusOk
		}
		return render(handle, messageJson, out)
	}
	if _, err := conversation.joined(turns); !errors.Is(err, errInferEngineTurnsUnfit) {
		t.Errorf("turns that are read otherwise answered %v", err)
	}
}
