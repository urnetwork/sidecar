//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The openings that an engine keeps (infer_engine_opening.go), over the stand-in of infer_engine_test.go. The library's
// part is in infer_engine_litert_test.go, and the real library's in infer_engine_opening_real_test.go.

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The words after an opening's name that make it long enough to keep.
var testInferOpeningWords = strings.Repeat(" The garden club meets on Mondays.", 200)

// Answers with what the conversation read: its opening's name, then each message it was sent.
func testInferEngineRecall(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
	chunk(&inferEngineChunk{Text: testInferEngineOpeningName(conversation.config) + ": " + strings.Join(conversation.texts, " / ")})
	return &InferUsage{InputTokens: 1, OutputTokens: 1}, nil
}

// A helper that keeps two openings, over backend, and its loaded model of instances engines.
func newTestInferOpeningWorld(t *testing.T, backend *testInferEngineBackend, instances int, change func(settings *inferEngineLoadSettings)) (*testInferEngineHelperWorld, uint64) {
	t.Helper()
	world := newTestInferEngineHelperWorld(t, backend, nil)
	params := testInferEngineLoadParams(t, instances)
	params.Settings.OpeningMaxCount, params.Settings.OpeningMinByteCount = 2, 1024
	if change != nil {
		change(params.Settings)
	}
	result := &inferEngineLoadResult{}
	world.result(t, world.send(t, inferEngineMethodLoad, params), result)
	return world, result.Handle
}

// agent's call with the system text that name opens, of texts, the last of which is asked.
func testInferOpeningParams(handle uint64, agent string, name string, texts ...string) *inferEngineGenerateParams {
	params := &inferEngineGenerateParams{
		Handle: handle, Conversation: agent, Effort: InferEffortOff,
		Messages: []*InferMessage{{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: name + testInferOpeningWords}}}},
		Tools:    []*InferTool{{Name: "read", Description: "Reads a file.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
	for _, text := range texts {
		params.Messages = append(params.Messages, testInferUserMessage(text))
	}
	return params
}

// The answer of params' call, which must end well.
func (self *testInferEngineHelperWorld) answer(t *testing.T, params *inferEngineGenerateParams) string {
	t.Helper()
	events := self.stream(t, self.send(t, inferEngineMethodGenerate, params))
	if last := events[len(events)-1]; last.Kind != InferEventEnd {
		t.Fatalf("the call ended %+v", last.Error)
	}
	return testInferText(events)
}

// What the engine did after the load.
func testInferOpeningEvents(backend *testInferEngineBackend) []string {
	return backend.recorded()[1:]
}

// Fails where the engine did anything but want.
func testInferOpeningExpect(t *testing.T, backend *testInferEngineBackend, want ...string) {
	t.Helper()
	if events := testInferOpeningEvents(backend); !slices.Equal(events, want) {
		t.Errorf("the engine saw %q, want %q", events, want)
	}
}

// Agents with one opening have it read once, each on a copy that holds its own messages and none of another's, those
// before its first answer among them, and each goes on with its own.
func TestInferOpeningIsReadOnce(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	for i, expected := range []struct {
		params *inferEngineGenerateParams
		answer string
	}{
		{params: testInferOpeningParams(handle, "agent-a", "club", "my number is 4711"), answer: "club: my number is 4711"},
		{params: testInferOpeningParams(handle, "agent-b", "club", "be brief", "it is Monday", "which number?"), answer: "club: be brief\nit is Monday\nwhich number?"},
		{params: testInferOpeningParams(handle, "agent-c", "club", "which number?"), answer: "club: which number?"},
	} {
		if answer := world.answer(t, expected.params); answer != expected.answer {
			t.Errorf("call %d answered %q, want %q", i, answer, expected.answer)
		}
	}
	next := testInferOpeningParams(handle, "agent-c", "club", "which number?")
	next.Messages = append(next.Messages, &InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: "club: which number?"}}},
		testInferUserMessage("and now?"))
	if answer := world.answer(t, next); answer != "club: which number? / and now?" {
		t.Errorf("the next turn answered %q", answer)
	}
	testInferOpeningExpect(t, backend, "read 0 club", "copy 0 club", "send tools", "close", "copy 0 club", "send tools", "close", "copy 0 club", "send tools", "send tools")
	world.result(t, world.send(t, inferEngineMethodUnload, &inferEngineUnloadParams{Handle: handle}), nil)
	if events := testInferOpeningEvents(backend); !slices.Equal(events[len(events)-3:], []string{"close", "drop club", "unload 0"}) {
		t.Errorf("the unload did %q", events)
	}
}

// Another system text, tool, sampling, effort or mode is another opening, and another model has its own. A schema is the
// message's, so it makes no other.
func TestInferOpeningIsItsBytesOwn(t *testing.T) {
	heat := 0.5
	for name, change := range map[string]func(params *inferEngineGenerateParams){
		"system":   func(params *inferEngineGenerateParams) { params.Messages[0].Parts[0].Text += "." },
		"tool":     func(params *inferEngineGenerateParams) { params.Tools[0].Description += "." },
		"no tool":  func(params *inferEngineGenerateParams) { params.Tools = nil },
		"sampling": func(params *inferEngineGenerateParams) { params.Sampling = &InferSampling{Temperature: &heat} },
		"effort":   func(params *inferEngineGenerateParams) { params.Effort = InferEffortHigh },
	} {
		backend := &testInferEngineBackend{answer: testInferEngineRecall}
		world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
		world.answer(t, testInferOpeningParams(handle, "agent-a", "club", "one"))
		other := testInferOpeningParams(handle, "agent-b", "club", "two")
		change(other)
		world.answer(t, other)
		world.answer(t, testInferOpeningParams(handle, "agent-c", "club", "three"))
		if reads := testInferOpeningReads(backend); reads != 2 {
			t.Errorf("%s: %d openings were read", name, reads)
		}
	}

	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	params := testInferEngineLoadParams(t, 1)
	params.Settings.OpeningMaxCount = 2
	result := &inferEngineLoadResult{}
	world.result(t, world.send(t, inferEngineMethodLoad, params), result)
	world.answer(t, testInferOpeningParams(handle, "agent-a", "club", "one"))
	world.answer(t, testInferOpeningParams(result.Handle, "agent-b", "club", "two"))
	if reads := testInferOpeningReads(backend); reads != 2 {
		t.Errorf("two models read %d openings", reads)
	}

	backend = &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle = newTestInferOpeningWorld(t, backend, 1, nil)
	for i := range 2 {
		params := testInferOpeningParams(handle, fmt.Sprint("agent-", i), "club", "one")
		params.Tools, params.Schema = nil, json.RawMessage(fmt.Sprintf(`{"type":"object","title":"%d"}`, i))
		world.answer(t, params)
	}
	if reads := testInferOpeningReads(backend); reads != 1 {
		t.Errorf("two schemas read %d openings", reads)
	}
}

// How many openings the engine read.
func testInferOpeningReads(backend *testInferEngineBackend) int {
	count := 0
	for _, event := range backend.recorded() {
		if strings.HasPrefix(event, "read ") {
			count += 1
		}
	}
	return count
}

// An engine keeps as many as it is told, the one used longest ago going first, and none that is short or where it is told
// to keep none.
func TestInferOpeningsAreBounded(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	for i, name := range []string{"one", "two", "one", "three", "one", "two"} {
		world.answer(t, testInferOpeningParams(handle, fmt.Sprint("agent-", i), name, "hello"))
	}
	kept := []string{}
	for _, event := range testInferOpeningEvents(backend) {
		if strings.HasPrefix(event, "read ") || strings.HasPrefix(event, "drop ") {
			kept = append(kept, event)
		}
	}
	if want := []string{"read 0 one", "read 0 two", "drop two", "read 0 three", "drop three", "read 0 two"}; !slices.Equal(kept, want) {
		t.Errorf("the engine kept %q, want %q", kept, want)
	}

	for name, change := range map[string]func(settings *inferEngineLoadSettings){
		"none":  func(settings *inferEngineLoadSettings) { settings.OpeningMaxCount = 0 },
		"short": func(settings *inferEngineLoadSettings) { settings.OpeningMinByteCount = 1024 * 1024 },
	} {
		backend := &testInferEngineBackend{answer: testInferEngineRecall}
		world, handle := newTestInferOpeningWorld(t, backend, 1, change)
		world.answer(t, testInferOpeningParams(handle, "agent-a", "club", "hello"))
		t.Log(name)
		testInferOpeningExpect(t, backend, "open 0 tools 0", "send tools")
	}
}

// Stops call id of world and answers how it ended.
func (self *testInferEngineHelperWorld) cancel(t *testing.T, id uint64) *InferEvent {
	t.Helper()
	cancelId := self.send(t, inferEngineMethodCancel, &inferEngineCancelParams{Id: id})
	var last *InferEvent
	for canceled := false; last == nil || !canceled; {
		answer := self.next(t)
		switch {
		case answer.Id == cancelId:
			canceled = true
		case answer.Event != nil && (answer.Event.Kind == InferEventEnd || answer.Event.Kind == InferEventError):
			last = answer.Event
		}
	}
	return last
}

// A cancel under an agent's own message leaves the opening for the next one. A cancel while the opening is read ends the
// call at once, and the next agent reads it anew.
func TestInferOpeningOutlivesACanceledAgent(t *testing.T) {
	started := make(chan struct{}, 1)
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		if message.Content[0].Text == "wait" {
			started <- struct{}{}
			<-conversation.canceled
			return nil, errInferEngineCanceled
		}
		return testInferEngineRecall(conversation, message, chunk)
	}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	id := world.send(t, inferEngineMethodGenerate, testInferOpeningParams(handle, "agent-a", "club", "wait"))
	<-started
	if last := world.cancel(t, id); last.Kind != InferEventError || last.Error.Code != InferErrorCanceled {
		t.Fatalf("the canceled call ended %+v", last)
	}
	if answer := world.answer(t, testInferOpeningParams(handle, "agent-b", "club", "hello")); answer != "club: hello" {
		t.Errorf("the next agent answered %q", answer)
	}
	testInferOpeningExpect(t, backend, "read 0 club", "copy 0 club", "send tools", "cancel", "close", "copy 0 club", "send tools")

	backend = &testInferEngineBackend{answer: testInferEngineRecall}
	backend.reading = func(opening *testInferEngineOpening) error {
		started <- struct{}{}
		<-opening.canceled
		return errInferEngineCanceled
	}
	world, handle = newTestInferOpeningWorld(t, backend, 1, nil)
	id = world.send(t, inferEngineMethodGenerate, testInferOpeningParams(handle, "agent-a", "club", "hello"))
	<-started
	if last := world.cancel(t, id); last.Kind != InferEventError || last.Error.Code != InferErrorCanceled {
		t.Fatalf("the canceled read ended %+v", last)
	}
	backend.reading = nil
	if answer := world.answer(t, testInferOpeningParams(handle, "agent-b", "club", "hello")); answer != "club: hello" {
		t.Errorf("the next agent answered %q", answer)
	}
	testInferOpeningExpect(t, backend, "read 0 club", "cancel the read", "drop club", "read 0 club", "copy 0 club", "send tools")
}

// An opening that fails to be read, or that a conversation doesn't fit, costs the call nothing but time: it opens its
// conversation as before. Nothing is read for one that doesn't fit, and no other opening is dropped for it.
func TestInferOpeningFailureIsNotTheCalls(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	backend.reading = func(opening *testInferEngineOpening) error { return errors.New("no memory") }
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	if answer := world.answer(t, testInferOpeningParams(handle, "agent-a", "club", "hello")); answer != "club: hello" {
		t.Errorf("answered %q", answer)
	}
	testInferOpeningExpect(t, backend, "read 0 club", "drop club", "open 0 tools 0", "send tools")

	backend = &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle = newTestInferOpeningWorld(t, backend, 1, func(settings *inferEngineLoadSettings) { settings.OpeningMaxCount = 1 })
	world.answer(t, testInferOpeningParams(handle, "agent-a", "club", "hello"))
	backend.unfit = true
	world.answer(t, testInferOpeningParams(handle, "agent-b", "club", "hello"))
	world.answer(t, testInferOpeningParams(handle, "agent-c", "other", "hello"))
	backend.unfit = false
	world.answer(t, testInferOpeningParams(handle, "agent-d", "club", "hello"))
	testInferOpeningExpect(t, backend, "read 0 club", "copy 0 club", "send tools", "close", "open 0 tools 0", "send tools", "close", "drop other", "open 0 tools 0", "send tools",
		"close", "copy 0 club", "send tools")
}

// Where the device is short of memory the openings go as the call ends, and none is read until it isn't.
func TestInferOpeningsGoWhereMemoryIsShort(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	settings := &inferEngineLoadSettings{OpeningMaxCount: 2}
	pool := newInferEnginePool([]inferEngineModel{&testInferEngineModel{backend: backend}}, settings)
	short := false
	pool.instances[0].openings.memoryShort = func() bool { return short }
	start := func() error {
		instance := pool.acquire("agent", [32]byte{})
		defer pool.release(instance)
		_, _, err := instance.openings.start(&inferEngineRunning{cancel: func() {}}, &inferEngineConversationConfig{System: "club"}, json.RawMessage(`{}`))
		return err
	}
	if err := start(); err != nil {
		t.Fatal(err)
	}
	short = true
	if err := start(); !errors.Is(err, errInferEngineOpeningUnfit) {
		t.Errorf("a start without memory answered %v", err)
	}
	short = false
	if err := start(); err != nil {
		t.Fatal(err)
	}
	short = true
	pool.release(pool.acquire("agent", [32]byte{}))
	if want := []string{"read 0 club", "copy 0 club", "drop club", "read 0 club", "copy 0 club", "drop club"}; !slices.Equal(backend.recorded(), want) {
		t.Errorf("the engine saw %q, want %q", backend.recorded(), want)
	}
}

// A device that says how much of its memory is free is short of all of it and never of none.
func TestInferEngineMemoryShortIsAPart(t *testing.T) {
	if inferEngineMemoryShort(0) {
		t.Error("short of no memory at all")
	}
}

// Of two engines, a new agent gets the one that has read its opening, though another agent's conversation is on it, and
// an agent its own conversation before either.
func TestInferOpeningChoosesItsEngine(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle := newTestInferOpeningWorld(t, backend, 2, nil)
	first := testInferOpeningParams(handle, "agent-a", "club", "one")
	world.answer(t, first)
	world.answer(t, testInferOpeningParams(handle, "agent-b", "other", "two"))
	world.answer(t, testInferOpeningParams(handle, "agent-c", "other", "three"))
	next := testInferOpeningParams(handle, "agent-a", "club", "one")
	next.Messages = append(next.Messages, &InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: "club: one"}}}, testInferUserMessage("four"))
	if answer := world.answer(t, next); answer != "club: one / four" {
		t.Errorf("answered %q", answer)
	}
	testInferOpeningExpect(t, backend, "read 0 club", "copy 0 club", "send tools", "read 1 other", "copy 1 other", "send tools", "close", "copy 1 other", "send tools", "send tools")
}

// A Harness's call goes to the engine without its run's salt, and its first message starts with a mark of the run's and
// the agent's own, the same at each of its calls. Its request stays as it was. A call of anybody else is left alone.
func TestInferEngineTakesTheSaltOff(t *testing.T) {
	salt := func() string {
		line, err := NewInferCacheSalt(nil)
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	request := func(saltLine string) *InferRequest {
		runId, agentId := NewId(), NewId()
		return &InferRequest{RunId: &runId, AgentId: &agentId, Messages: []*InferMessage{
			{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: inferCacheSaltText(saltLine, "You help.")}}},
			testInferUserMessage("hello"),
		}}
	}
	one := salt()
	first := request(one)
	before, _ := json.Marshal(first)
	cut, mark := inferEngineRequestOf(first)
	if text := cut.Messages[0].Text(); text != "You help." {
		t.Errorf("the engine reads the system text %q", text)
	}
	if after, _ := json.Marshal(first); string(after) != string(before) {
		t.Error("the caller's request changed")
	}
	if _, again := inferEngineRequestOf(first); again != mark {
		t.Errorf("a run's next call is marked %s, not %s", again, mark)
	}
	written, isMark := strings.CutPrefix(strings.TrimSuffix(mark, inferEngineRunMarkSuffix), inferEngineRunMarkPrefix)
	if line, _ := InferCacheSaltCut(mark + "\nhello"); line != "" || !isMark || strings.Contains(one, written) {
		t.Errorf("the mark %q is a salt's line or shows the salt", mark)
	}
	// a model that takes the line for something finds no tool that does: it is no id, no start of one, no path and no address
	if _, err := ParseToolId(written); err == nil || isEvsPlaceText(mark) || len(mark) > 48 {
		t.Errorf("the mark %q can be taken for something", mark)
	}
	if digits, _ := repoIdStart(written); digits != "" {
		t.Errorf("the mark %q has digits of an id: %s", mark, digits)
	}
	marks := map[string]bool{mark: true}
	for _, other := range []*InferRequest{request(one), request(salt()), request(salt())} {
		_, mark := inferEngineRequestOf(other)
		marks[mark] = true
	}
	if len(marks) != 4 {
		t.Errorf("four agents, two of them with one salt, got the marks %v", marks)
	}

	outside := request(one)
	outside.RunId = nil
	gateway := request(one)
	gateway.Binding = &InferBinding{}
	unsalted := request(one)
	unsalted.Messages[0].Parts[0].Text = "You help."
	for name, other := range map[string]*InferRequest{"no run": outside, "a gateway's": gateway, "no salt": unsalted} {
		text := other.Messages[0].Text()
		if cut, mark := inferEngineRequestOf(other); cut.Messages[0].Text() != text || mark != "" {
			t.Errorf("%s: the engine reads %q, marked %q", name, cut.Messages[0].Text(), mark)
		}
	}

	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	for _, mark := range []string{"(one)", "(two)"} {
		params := testInferOpeningParams(handle, "agent"+mark, "club", "be brief", "hello")
		params.RunMark = mark
		if answer, want := world.answer(t, params), "club: "+mark+"\nbe brief\nhello"; answer != want {
			t.Errorf("answered %q, want %q", answer, want)
		}
	}
	if reads := testInferOpeningReads(backend); reads != 1 {
		t.Errorf("two runs read %d openings", reads)
	}
}

// The mark goes before the first message of the person's, whatever that starts with, and nowhere without one.
func TestInferEngineMarkTurns(t *testing.T) {
	picture := &inferEngineMessage{Role: "user", Content: []*inferEngineContentPart{{Type: "image", Blob: "AA=="}}}
	inferEngineMarkTurns("[m]", []*inferEngineMessage{{Role: "assistant"}, picture})
	if len(picture.Content) != 2 || picture.Content[0].Text != "[m]\n" {
		t.Errorf("a picture's message became %+v", picture.Content)
	}
	answer := &inferEngineMessage{Role: "assistant", Content: []*inferEngineContentPart{{Type: "text", Text: "yes"}}}
	inferEngineMarkTurns("[m]", []*inferEngineMessage{answer})
	if answer.Content[0].Text != "yes" {
		t.Errorf("the model's own message became %q", answer.Content[0].Text)
	}
}
