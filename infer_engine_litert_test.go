//go:build (ur_engine || darwin) && !ios && !ios_extension && !sidecar_http

package sidecar

// The binding's calls on one conversation (infer_engine_litert.go), over a stand-in of the C API that fails where two of
// them overlap: engine.h's threading model has a handle take one call at a time.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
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

// One answer of the library: its messages, why it says that it ended, and the tokens that it wrote.
type testInferLiteRtAnswer struct {
	messages  []string
	finish    string
	stepCount int
}

// A backend of one model over a stand-in of the library that gives answers, one for each message it is sent, and then "Done."
type testInferLiteRtAnswers struct {
	model *inferEngineLiteRtModel
	// the conversations and what was asked of them
	library *testInferLiteRtCopies
	// each message sent, and the longest answer asked for with it, 0 for none
	sent   []string
	limits []int32
	// the earlier turns of each conversation that was opened with some
	histories []string
}

// See inferEngineBackend.
func (self *testInferLiteRtAnswers) load(params *inferEngineLoadParams) ([]inferEngineModel, error) {
	return []inferEngineModel{self.model}, nil
}

// The backend over answers.
func newTestInferLiteRtAnswers(t *testing.T, answers ...*testInferLiteRtAnswer) *testInferLiteRtAnswers {
	library := &testInferLiteRtCopies{t: t, shared: map[uintptr]int{}, read: map[uintptr]string{}, loaded: -1}
	self := &testInferLiteRtAnswers{model: library.model(), library: library}
	api, backend := self.model.api, self.model.backend
	limit := int32(0)
	texts, finish, stats := [][]byte{}, []byte{}, []byte{}
	api.engineDelete = func(engine uintptr) {}
	setMessages := api.conversationConfigSetMessages
	api.conversationConfigSetMessages = func(config uintptr, messagesJson string) int32 {
		self.histories = append(self.histories, messagesJson)
		return setMessages(config, messagesJson)
	}
	api.optionalArgsSetMaxOutput = func(args uintptr, maxOutputTokens int32) int32 {
		limit = maxOutputTokens
		return inferEngineLiteRtStatusOk
	}
	api.conversationSendStream = func(conversation uintptr, messageJson string, extraContext uintptr, args uintptr, callback uintptr, callbackData uintptr) int32 {
		answer := &testInferLiteRtAnswer{messages: []string{`{"role":"assistant","content":[{"type":"text","text":"Done."}]}`}, finish: "stop", stepCount: 2}
		if len(self.sent) < len(answers) {
			answer = answers[len(self.sent)]
		}
		self.sent, self.limits, limit = append(self.sent, messageJson), append(self.limits, limit), 0
		texts = [][]byte{}
		for _, message := range answer.messages {
			texts = append(texts, append([]byte(message), 0))
		}
		finish = append([]byte(answer.finish), 0)
		stats = append(fmt.Appendf(nil, `{"metrics":{"plain_steps":%d}}`, answer.stepCount), 0)
		go func() {
			// the last chunk ends the answer and holds nothing of it
			for chunk := range len(answer.messages) + 1 {
				backend.chunk(callbackData, uintptr(chunk+1))
			}
		}()
		return inferEngineLiteRtStatusOk
	}
	api.chunkGetText = func(chunk uintptr, out **byte) int32 {
		if int(chunk) <= len(texts) {
			*out = &texts[chunk-1][0]
		}
		return inferEngineLiteRtStatusOk
	}
	api.chunkIsFinal = func(chunk uintptr, out *bool) int32 {
		*out = len(texts) < int(chunk)
		return inferEngineLiteRtStatusOk
	}
	api.chunkGetFinishReason = func(chunk uintptr, out **byte) int32 {
		*out = &finish[0]
		return inferEngineLiteRtStatusOk
	}
	api.chunkGetExecutorStats = func(chunk uintptr, out **byte) int32 {
		*out = &stats[0]
		return inferEngineLiteRtStatusOk
	}
	return self
}

// A message of text as the library gives it.
func testInferLiteRtText(t *testing.T, text string) string {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"role": "assistant", "content": []map[string]string{{"type": "text", "text": text}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// A person saw half of a tool call as the model's answer: the library gives a call that the longest answer cut as text, with
// the end of a finished answer. Now it is a call that was cut, with arguments that nobody can run, and the answer's end says
// so, as it does for a text that was cut. One that the full window cut fails without a word of the call.
func TestInferLiteRtCutCallIsNoText(t *testing.T) {
	const longest = 16
	whole := `{"role":"assistant","tool_calls":[{"type":"function","function":{"name":"read_file","arguments":{"path":"notes/plan.md"}}}]}`
	wholeCall := []string{`read_file {"path":"notes/plan.md"}`}
	// as v0.21.0 gave them for Gemma 4 and Qwen3.5
	gemma := `<|tool_call>call:write_file{path:<|"|>fruit.txt<|"|>,text:<|"|>Apple: A crisp, sweet`
	gemmaCall := []string{`write_file {path:"fruit.txt",text:"Apple: A crisp, sweet`}
	// Bolt writes its calls in Gemma's form, by its own template
	bolt := `<|tool_call>call:ur_bash{command:<|"|>ur find lamps --limit 5<|"|>,quiet:true,within:[<|"|>notes<|"|>,<|"|>har`
	qwen := "<tool_call>\n<function=write_file>\n<parameter=path>\nfruit.txt\n</parameter>\n<parameter=text"
	for _, each := range []struct {
		name string
		// the library's messages: a text, or one that begins with { as it is
		messages []string
		steps    int
		full     bool
		noTools  bool
		text     string
		calls    []string
		cut      bool
		// the conversation is gone on with though the answer was cut
		goesOn bool
	}{
		{name: "gemma's call", messages: []string{gemma}, steps: longest, calls: gemmaCall, cut: true},
		{name: "bolt's call", messages: []string{bolt}, steps: longest, calls: []string{`ur_bash {command:"ur find lamps --limit 5",quiet:true,within:["notes","har`}, cut: true},
		{name: "qwen3.5's call", messages: []string{qwen}, steps: longest, calls: []string{"write_file <parameter=path>\nfruit.txt\n</parameter>\n<parameter=text"}, cut: true},
		{name: "a call in JSON", messages: []string{"<tool_call>\n" + `{"name": "write_file", "arguments": {"path": "fru`}, steps: longest, calls: []string{`write_file {"path": "fru`}, cut: true},
		{name: "a call whose arguments are whole", messages: []string{"<tool_call>\n" + `{"name": "read_file", "arguments": {"path": "fruit.txt"}`}, steps: longest, calls: []string{`read_file {"path": "fruit.txt"`}, cut: true},
		{name: "a call without arguments", messages: []string{`<|tool_call>call:list_files{}`}, steps: longest, calls: []string{`list_files {`}, cut: true},
		{name: "a call after its name", messages: []string{"<tool_call>\n<function=list_files>\n"}, steps: longest, calls: []string{`list_files {`}, cut: true},
		{name: "a call within its name", messages: []string{`<|tool_call>call:wri`}, steps: longest, cut: true},
		{name: "a call after a text", messages: []string{"I'll write", " it down.", gemma}, steps: longest, text: "I'll write it down.", calls: gemmaCall, cut: true},
		{name: "a call in two parts", messages: []string{gemma[:20], gemma[20:]}, steps: longest, calls: gemmaCall, cut: true},
		{name: "a call after a whole one", messages: []string{whole, gemma}, steps: longest, calls: append(slices.Clone(wholeCall), gemmaCall...), cut: true},
		{name: "a call that the full window cut", messages: []string{gemma}, steps: longest - 1, full: true},
		{name: "a text", messages: []string{"Apples are", " sweet and"}, steps: longest, text: "Apples are sweet and", cut: true, goesOn: true},
		{name: "a whole call", messages: []string{whole}, steps: longest - 1, calls: wholeCall},
		{name: "a whole text", messages: []string{"Apples are sweet."}, steps: longest - 1, text: "Apples are sweet."},
		// an answer that ends by itself in the middle of a call, or whose count says so (a drafter's)
		{name: "a call that ends open", messages: []string{gemma}, steps: longest - 1, calls: gemmaCall, cut: true},
		// a person asks how a model writes its calls
		{name: "a text on the mark", messages: []string{"Qwen opens a call with <tool_call> and", " closes it with its end."}, steps: longest - 1,
			text: "Qwen opens a call with <tool_call> and closes it with its end."},
		{name: "a text on the mark that is cut", messages: []string{"Qwen opens a call with <tool_call> and"}, steps: longest,
			text: "Qwen opens a call with <tool_call> and", cut: true, goesOn: true},
		{name: "a text that ends in the mark", messages: []string{"Gemma opens a call with ", "<|tool_call>"}, steps: longest - 1, text: "Gemma opens a call with <|tool_call>"},
		{name: "a text with a whole call in a code block", messages: []string{"Like this:\n```\n" + qwen, "></parameter>\n</function>\n</tool_call>\n```\nThat's all."}, steps: longest - 1,
			text: "Like this:\n```\n" + qwen + "></parameter>\n</function>\n</tool_call>\n```\nThat's all."},
		{name: "a text on the mark before a call", messages: []string{"A call opens with <tool_call>, so: ", gemma}, steps: longest,
			text: "A call opens with <tool_call>, so: ", calls: gemmaCall, cut: true},
		{name: "a text on calls where there are no tools", messages: []string{"Qwen opens a call with <tool_call>"}, steps: longest - 1, noTools: true, text: "Qwen opens a call with <tool_call>"},
	} {
		answer := &testInferLiteRtAnswer{finish: "stop", stepCount: each.steps}
		if each.full {
			answer.finish = inferEngineLiteRtFinishContextWindow
		}
		for _, message := range each.messages {
			if !strings.HasPrefix(message, "{") {
				message = testInferLiteRtText(t, message)
			}
			answer.messages = append(answer.messages, message)
		}
		backend := newTestInferLiteRtAnswers(t, answer)
		router, _ := newTestInferBundledRouter(t, backend)
		request := testInferRequest("local-gemma-4-e2b-off", "")
		request.MaxOutput = longest
		if !each.noTools {
			for _, name := range []string{"read_file", "write_file", "list_files"} {
				request.Tools = append(request.Tools, &InferTool{Name: name, Schema: json.RawMessage(`{"type":"object"}`)})
			}
		}
		stream, err := router.Infer(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		events := testInferDrain(t, stream)
		if text := testInferText(events); text != each.text {
			t.Errorf("%s: the answer's text is %q, want %q", each.name, text, each.text)
		}
		calls, cut := []string{}, false
		for _, event := range events {
			switch event.Kind {
			case InferEventToolCallEnd:
				calls = append(calls, event.ToolCall.Name+" "+event.ToolCall.Arguments)
			case InferEventUsage:
				cut = event.Usage.CutByLength(0)
			}
		}
		if !slices.Equal(calls, each.calls) {
			t.Errorf("%s: the answer calls %q, want %q", each.name, calls, each.calls)
		}
		if cut != each.cut {
			t.Errorf("%s: the answer's end says cut %t, want %t", each.name, cut, each.cut)
		}
		if failed := events[len(events)-1].Error; (failed != nil) != each.full || failed != nil && failed.Code != InferErrorContextLength {
			t.Errorf("%s: the answer failed with %v", each.name, failed)
		}
		// a conversation that holds half a call isn't gone on with
		if gone := len(backend.library.deleted) != 0; gone != (each.full || each.cut && !each.goesOn) {
			t.Errorf("%s: its conversation was let go: %t", each.name, gone)
		}
	}
}

// A run over the router, whose models it takes.
type testInferLiteRtRunRouter struct {
	*harnessScriptedRouter
	router *inferRouter
}

// See HarnessRouter.
func (self *testInferLiteRtRunRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	return self.router.Infer(ctx, request)
}

// A run could end on half a tool call that it took for the model's last word. Now nothing of the half runs or is shown, the
// model is told that the call was too long, and the run goes on with the shorter one that it makes. The half goes back to the
// model as a call without arguments.
func TestInferLiteRtCutCallIsAskedForAgain(t *testing.T) {
	short := `{"role":"assistant","tool_calls":[{"type":"function","function":{"name":"write_file","arguments":{"text":"Apple"}}}]}`
	// with a drafter the library counts its rounds, which are fewer than the tokens, so the count alone says nothing of the cut
	const stepCount = 100
	for name, half := range map[string]string{
		"gemma and bolt": `<|tool_call>call:write_file{text:<|"|>Apple: A crisp, sweet`,
		"qwen":           "<tool_call>\n<function=write_file>\n<parameter=text>\nApple: A crisp, sweet",
	} {
		backend := newTestInferLiteRtAnswers(t,
			&testInferLiteRtAnswer{messages: []string{testInferLiteRtText(t, half)}, finish: "stop", stepCount: stepCount},
			&testInferLiteRtAnswer{messages: []string{short}, finish: "stop", stepCount: 12})
		router, _ := newTestInferBundledRouter(t, backend)
		catalog, err := router.Catalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		over := &testInferLiteRtRunRouter{harnessScriptedRouter: newHarnessScriptedRouter(t), router: router}
		over.catalog = catalog
		written := []string{}
		world := newHarnessTestWorld(t, over.harnessScriptedRouter, map[string]*HarnessToolSpec{"write_file": harnessLoopTool("write_file", "", HarnessToolTierWrite,
			func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
				written = append(written, string(args))
				return &HarnessToolResult{Text: "wrote", Trust: HarnessToolTrusted}, nil
			})}, &HarnessArgs{Router: over})
		agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Write about apples.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		harnessAwaitIdle(t, agent)
		if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopEnded {
			t.Errorf("%s: the run stopped with %q", name, stop)
		}
		for _, event := range events {
			if event.Type != HarnessEventMessageEnd || event.Message().Role() != HarnessPiRoleAssistant {
				continue
			}
			if text := event.Message().Text(); strings.Contains(text, "tool_call>") {
				t.Errorf("%s: the person reads %q", name, text)
			}
		}
		if len(backend.sent) < 3 || !strings.Contains(backend.sent[1], "Shorten or split the tool call") {
			t.Errorf("%s: the model was sent %q", name, backend.sent)
		}
		// as an object, which is all that the models' templates take
		if !slices.ContainsFunc(backend.histories, func(history string) bool { return strings.Contains(history, `"name":"write_file","arguments":{}`) }) {
			t.Errorf("%s: the cut call went back in %q", name, backend.histories)
		}
		if want := []string{`{"text":"Apple"}`}; !slices.Equal(written, want) {
			t.Errorf("%s: what ran is %q, want %q", name, written, want)
		}
	}
}

// A run names no longest answer, and the library was told none: an answer that didn't end went on until it had filled the
// window, and the run shortened its conversation where it was the answer that was too long. The library is told the model's
// own longest, or the request's where that is shorter.
func TestInferLiteRtIsToldTheLongestAnswer(t *testing.T) {
	const own = 8 * 1024
	for _, each := range []struct{ asked, want int }{{asked: 0, want: own}, {asked: 32000, want: own}, {asked: 100, want: 100}} {
		backend := newTestInferLiteRtAnswers(t)
		router, _ := newTestInferBundledRouter(t, backend)
		request := testInferRequest("local-gemma-4-e2b-off", "")
		request.MaxOutput = each.asked
		stream, err := router.Infer(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		testInferDrain(t, stream)
		if want := []int32{int32(each.want)}; !slices.Equal(backend.limits, want) {
			t.Errorf("for %d the library is told %d, want %d", each.asked, backend.limits, want)
		}
	}
}
