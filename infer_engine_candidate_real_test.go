//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// Any model file on the built ur-engine, before a release lists it: the conversations that a file names are asked one after
// the other, each on an engine of its own, and every answer is written down with its calls, its times and what the engine
// counted. Whether an answer is right is for the reader. The test fails where a conversation doesn't end well.
//
//	UR_TEST_LOCAL_ENGINE, UR_TEST_LOCAL_FILES  see infer_engine_real_test.go
//	UR_TEST_CANDIDATE_MANIFEST  a list of models as infer_manifest.json is one, with the model in it
//	UR_TEST_CANDIDATE_MODEL     the model's name there
//	UR_TEST_CANDIDATE_ASK       the conversations, a testInferCandidateAsk a line
//	UR_TEST_CANDIDATE_OUT       where the answers go, a testInferCandidateAnswer a line

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// A conversation to have.
type testInferCandidateAsk struct {
	Id     string `json:"id"`
	Effort string `json:"effort"`
	System string `json:"system"`
	// The person's words, a turn each.
	Turns []string `json:"turns"`
	// What the one tool, read_note, answers; no tool without it.
	Note      string         `json:"note"`
	MaxOutput int            `json:"max_output"`
	Sampling  *InferSampling `json:"sampling"`
	// Whether it goes on with the engine of the conversation before it.
	SameEngine bool `json:"same_engine"`
}

// One answer of the model's.
type testInferCandidateAnswer struct {
	Id        string           `json:"id"`
	Turn      int              `json:"turn"`
	Text      string           `json:"text"`
	Reasoning string           `json:"reasoning,omitempty"`
	Calls     []*InferToolCall `json:"calls,omitempty"`
	Usage     *InferUsage      `json:"usage"`
	// Until the first of the answer came, and until its end.
	FirstSeconds float64 `json:"first_seconds"`
	Seconds      float64 `json:"seconds"`
}

func TestLocalEngineCandidateAnswers(t *testing.T) {
	path, name, asked, out := os.Getenv("UR_TEST_CANDIDATE_MANIFEST"), os.Getenv("UR_TEST_CANDIDATE_MODEL"), os.Getenv("UR_TEST_CANDIDATE_ASK"), os.Getenv("UR_TEST_CANDIDATE_OUT")
	if path == "" || name == "" || asked == "" || out == "" {
		t.Skip("no model was asked: UR_TEST_CANDIDATE_MANIFEST, _MODEL, _ASK and _OUT name none")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultInferSettings()
	manifest, err := ParseInferManifest(data, settings)
	if err != nil {
		t.Fatal(err)
	}
	conversations, err := os.ReadFile(asked)
	if err != nil {
		t.Fatal(err)
	}
	written, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer written.Close()
	router, closeEngine := (*inferRouter)(nil), func() {}
	for lines := bufio.NewScanner(bytes.NewReader(conversations)); lines.Scan(); {
		ask := &testInferCandidateAsk{}
		if err := json.Unmarshal(lines.Bytes(), ask); err != nil {
			t.Fatal(err)
		}
		if router == nil || !ask.SameEngine {
			closeEngine()
			process := (*InferEngineProcess)(nil)
			router, process = newTestInferRealRouterOf(t, settings, manifest, name)
			closeEngine = process.Close
		}
		testInferCandidateConversation(t, router, "local-"+name+"-"+ask.Effort, ask, func(answer *testInferCandidateAnswer) {
			line, err := json.Marshal(answer)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := written.Write(append(line, '\n')); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Has the conversation, and gives each answer to note.
func testInferCandidateConversation(t *testing.T, router *inferRouter, model string, ask *testInferCandidateAsk, note func(answer *testInferCandidateAnswer)) {
	t.Helper()
	runId, agentId := NewId(), NewId()
	request := testInferRequest(model, "")
	request.RunId, request.AgentId, request.MaxOutput, request.Sampling = &runId, &agentId, ask.MaxOutput, ask.Sampling
	request.Messages = []*InferMessage{{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: ask.System}}}}
	if ask.Note != "" {
		request.Tools = []*InferTool{{Name: "read_note", Description: "Reads one of the person's notes.",
			Schema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"The note's name."}},"required":["name"]}`)}}
	}
	for i, words := range ask.Turns {
		request.Messages = append(request.Messages, testInferUserMessage(words))
		// a call and the answer after it, and a second call at most
		for range 3 {
			answer := testInferCandidateAnswerOf(t, router, request)
			answer.Id, answer.Turn = ask.Id, i
			note(answer)
			request.Messages = append(request.Messages, &InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: answer.Text}},
				Reasoning: answer.Reasoning, ToolCalls: answer.Calls})
			if len(answer.Calls) == 0 {
				break
			}
			for _, call := range answer.Calls {
				request.Messages = append(request.Messages, &InferMessage{Role: InferRoleTool, ToolCallId: call.Id, Parts: []*InferPart{{Kind: InferPartText, Text: ask.Note}}})
			}
		}
	}
}

// The model's next answer to request.
func testInferCandidateAnswerOf(t *testing.T, router *inferRouter, request *InferRequest) *testInferCandidateAnswer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testInferRealWait)
	defer cancel()
	begun := time.Now()
	events, err := router.Infer(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	answer := &testInferCandidateAnswer{}
	text, reasoning, calls := &strings.Builder{}, &strings.Builder{}, map[string]*InferToolCall{}
	for event := range events {
		if answer.FirstSeconds == 0 && event.Kind != InferEventStart {
			answer.FirstSeconds = time.Since(begun).Seconds()
		}
		switch event.Kind {
		case InferEventText:
			text.WriteString(event.Text)
		case InferEventReasoning:
			reasoning.WriteString(event.Text)
		case InferEventToolCallStart:
			call := &InferToolCall{Id: event.ToolCall.Id, Name: event.ToolCall.Name}
			calls[call.Id] = call
			answer.Calls = append(answer.Calls, call)
		case InferEventToolCallArgs:
			calls[event.ToolCall.Id].Arguments += event.ToolCall.Arguments
		case InferEventUsage:
			answer.Usage = event.Usage
		case InferEventError:
			t.Fatalf("%s: %s, after %q", event.Error.Code, event.Error.Message, text.String()+reasoning.String())
		}
	}
	answer.Text, answer.Reasoning, answer.Seconds = text.String(), reasoning.String(), time.Since(begun).Seconds()
	return answer
}
