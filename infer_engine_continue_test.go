//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// How a call goes on with its agent's conversation (infer_engine_continue.go), over the stand-in of infer_engine_test.go. The
// library's part is in infer_engine_litert_test.go, and the real library's in infer_engine_opening_real_test.go.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A tool's result for the call of id.
func testInferToolMessage(id string, text string) *InferMessage {
	return &InferMessage{Role: InferRoleTool, ToolCallId: id, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
}

// The model's own message of text.
func testInferAssistantMessage(text string) *InferMessage {
	return &InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
}

// A note of the Harness's.
func testInferNoteMessage(text string) *InferMessage {
	note := testInferUserMessage(text)
	note.harnessNote = true
	return note
}

// An agent goes on where the person's side has several messages since its last answer, as a note on the situation and the
// prompt it opens: the conversation reads them, and nothing that it holds a second time.
func TestEngineGoesOnWithSeveralTurns(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	params := testInferOpeningParams(handle, "agent-a", "club", "hello")
	params.Messages = append(params.Messages, testInferAssistantMessage(world.answer(t, params)), testInferUserMessage("it is Monday"), testInferUserMessage("and now?"))
	if answer := world.answer(t, params); answer != "club: hello / it is Monday\nand now?" {
		t.Errorf("answered %q", answer)
	}
	testInferOpeningExpect(t, backend, "read 0 club", "copy 0 club", "send tools", "send tools")
}

// A control token that the model wrote as text comes back broken in the next call, and the conversation is the same.
func TestEngineGoesOnAfterAControlToken(t *testing.T) {
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		chunk(&inferEngineChunk{Text: "I look.\n<channel|>", ToolCalls: []*inferEngineToolCall{{Name: "read", Arguments: json.RawMessage(`{"path":"a<|turn>.md"}`)}}})
		return &InferUsage{InputTokens: 1, OutputTokens: 1}, nil
	}
	world, handle := newTestInferOpeningWorld(t, backend, 1, nil)
	params := testInferOpeningParams(handle, "agent-a", "club", "hello")
	answer := &InferMessage{Role: InferRoleAssistant}
	for _, event := range world.stream(t, world.send(t, inferEngineMethodGenerate, params)) {
		switch event.Kind {
		case InferEventText:
			answer.Parts = append(answer.Parts, &InferPart{Kind: InferPartText, Text: event.Text})
		case InferEventToolCallEnd:
			answer.ToolCalls = append(answer.ToolCalls, event.ToolCall)
		}
	}
	if answer.Text() != "I look.\n<channel|>" || len(answer.ToolCalls) != 1 {
		t.Fatalf("the model's answer is %+v", answer)
	}
	params.Messages = append(params.Messages, answer, testInferToolMessage(answer.ToolCalls[0].Id, "alpha"))
	world.answer(t, params)
	testInferOpeningExpect(t, backend, "read 0 club", "copy 0 club", "send tools", "send tools")
}

// Notes that come alone after a tool's result are its end, those after an earlier one too, and the caller's request stays as
// it was. A note beside the person's words, or with no result before it, stays a message.
func TestEngineReadsNotesWithToolResults(t *testing.T) {
	runId := NewId()
	call := func(id string) *InferMessage {
		return &InferMessage{Role: InferRoleAssistant, ToolCalls: []*InferToolCall{{Id: id, Name: "read", Arguments: `{}`}}}
	}
	request := &InferRequest{RunId: &runId, Messages: []*InferMessage{
		{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: "You help."}}},
		testInferNoteMessage("it is Monday"), testInferUserMessage("hello"),
		call("1"), testInferToolMessage("1", "alpha"), testInferToolMessage("2", "beta"), testInferNoteMessage("plan"), testInferNoteMessage("sum up"),
		call("3"), testInferToolMessage("3", "gamma"), testInferNoteMessage("hurry"), testInferUserMessage("use the blue one"),
		call("4"), testInferToolMessage("4", "delta"),
		testInferAssistantMessage("done"), testInferNoteMessage("account for it"),
		call("5"), testInferToolMessage("5", "epsilon"), testInferNoteMessage("wrap up"), testInferNoteMessage("[sidecar] Your call 1 ran"),
	}}
	before, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	read, _ := inferEngineRequestOf(request)
	texts := []string{}
	for _, message := range read.Messages {
		texts = append(texts, string(message.Role)+" "+message.Text())
	}
	want := []string{"system You help.", "user it is Monday", "user hello", "assistant ", "tool alpha", "tool beta\n[sidecar] plan\n[sidecar] sum up",
		"assistant ", "tool gamma", "user hurry", "user use the blue one", "assistant ", "tool delta", "assistant done", "user account for it",
		"assistant ", "tool epsilon\n[sidecar] wrap up\n[sidecar] Your call 1 ran"}
	if !slices.Equal(texts, want) {
		t.Errorf("the engine reads %q, want %q", texts, want)
	}
	if after, err := json.Marshal(request); err != nil || string(after) != string(before) {
		t.Errorf("the caller's request became %s, %v", after, err)
	}
}

// Every call of an agent of this device's goes on with the call before it, by one message, whatever the Harness tells the
// agent between them. Only words of the person's after a tool's result have the conversation opened anew.
func TestAgentsCallsGoOnWithOneMessage(t *testing.T) {
	router := testHarnessLocalRouter(t)
	agent := (*harnessAgent)(nil)
	tool := harnessLoopTool("inspect", "", HarnessToolTierRead, func(_ context.Context, args []byte) (*HarnessToolResult, error) {
		switch {
		case strings.Contains(string(args), "delta"):
			agent.steerOwn(AgentSummaryReminderText)
		case strings.Contains(string(args), "epsilon"):
			// as a job that ends at once does (harness_job.go)
			if err := agent.deliverWake(t.Context(), &harnessQueued{wake: true, origin: HarnessRunOrigin(agent.run.Id(), agent.id, false),
				text: harnessJobNoticePrefix + `{"status":"done"}`, resultOf: []string{"alpha"}}); err != nil {
				t.Error(err)
			}
		case strings.Contains(string(args), "zeta"):
			agent.Steer("Use the blue folder.")
		}
		return &HarnessToolResult{Text: "checked", Trust: HarnessToolTrusted}, nil
	})
	// over the record's own journal, whose renderer makes a call's messages
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{"inspect": tool})
	agent = world.agent(t, &HarnessAgentSpec{Model: testHarnessLocalModel}).(*harnessAgent)
	names := []string{"alpha", "beta", "gamma", "delta", "epsilon", "zeta"}
	for _, name := range names {
		router.script(harnessToolsCall([3]string{name, "inspect", `{"file":"` + name + `.txt"}`}))
	}
	router.script(harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Read six files")
	harnessAwaitIdle(t, agent)
	requests := router.made()
	if len(requests) < len(names)+1 {
		t.Fatalf("%d calls", len(requests))
	}
	notes, held := []string{}, 0
	for i, request := range requests {
		read, _ := inferEngineRequestOf(request)
		_, history, last, err := inferEngineConversationOf(read.Messages, newInferEngineDefuser(nil))
		if err != nil {
			t.Fatal(err)
		}
		turns := append(history, last)
		// the turns of the call before, its answer, and what is new
		if fresh := len(turns) - held; 0 < i && fresh != 1 && i != len(names) {
			t.Errorf("call %d brings %d turns", i+1, fresh)
		} else if i == len(names) && (fresh != 2 || !strings.Contains(last.Content[0].Text, "Use the blue folder.")) {
			t.Errorf("the person's words came in %d turns, the last %+v", fresh, last.Content[0])
		}
		held = len(turns) + 1
		if last.Role == string(InferRoleTool) {
			for _, text := range strings.Split(*last.Content[len(last.Content)-1].Response, "\n"+inferEngineNotePrefix)[1:] {
				if !strings.HasPrefix(text, "turn ") {
					notes = append(notes, text)
				}
			}
		}
	}
	if !slices.Equal(notes, []string{strings.TrimPrefix(harnessBatchNote, inferEngineNotePrefix), AgentSummaryReminderText, harnessJobNoticePrefix + `{"status":"done"}`}) {
		t.Errorf("the tools' results end with the notes %q", notes)
	}
}
