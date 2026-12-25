//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The one way each API says that an answer's output limit cut it (DESIGN-COMPUTE §8.5's usage and end row): Chat
// Completions' finish_reason length, Messages' stop_reason max_tokens, and the Responses object's status incomplete
// with incomplete_details' reason max_output_tokens. A client that is told stop or tool_calls instead takes half an
// answer for a whole one, or runs a tool on arguments that were cut.

// What body, a whole answer of front's or a stream's last word on how it ended, says of the end.
func testGatewayEnding(t *testing.T, front string, stream bool, body string) string {
	t.Helper()
	whole := func() map[string]any {
		decoded := map[string]any{}
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatalf("%s: a whole answer that is no JSON object: %s", front, body)
		}
		return decoded
	}
	switch front {
	case "chat":
		answers := []map[string]any{}
		if stream {
			answers = testGatewayChatChunks(t, body)
		} else {
			answers = append(answers, whole())
		}
		ending := ""
		for _, answer := range answers {
			choices, _ := answer["choices"].([]any)
			for _, choice := range choices {
				if reason, _ := choice.(map[string]any)["finish_reason"].(string); reason != "" {
					ending = reason
				}
			}
		}
		return ending
	case "messages":
		if !stream {
			reason, _ := whole()["stop_reason"].(string)
			return reason
		}
		testGatewayMessagesConformance(t, body)
		for _, event := range testGatewayEvents(t, body) {
			if delta, _ := event.data["delta"].(map[string]any); event.name == "message_delta" {
				reason, _ := delta["stop_reason"].(string)
				return reason
			}
		}
	case "responses":
		response := map[string]any{}
		if stream {
			events := testGatewayEvents(t, body)
			last := events[len(events)-1]
			// Codex runs a turn again, at another charge, on any other terminal event
			if last.name != "response.completed" {
				t.Fatalf("a cut answer's stream ends with %s", last.name)
			}
			response, _ = last.data["response"].(map[string]any)
		} else {
			response = whole()
		}
		ending, _ := response["status"].(string)
		if details, _ := response["incomplete_details"].(map[string]any); details != nil {
			reason, _ := details["reason"].(string)
			ending += ": " + reason
		}
		return ending
	}
	t.Fatalf("%s: no word on how the answer ended: %s", front, body)
	return ""
}

// Each front, streamed and whole, says that the output limit cut the answer: at the request's own maximum, at the
// model's where the request asks none, and where the provider says so far below both. A cut outranks a tool call, whose
// arguments may be cut too; an answer below its limit ends as before. The cut answer is recorded completed with its
// usage, since it was given and charged.
func TestGatewaySaysWhatCutTheAnswer(t *testing.T) {
	const modelMaximum = 32 * 1024
	cutTool := []*testGatewayToolCall{{id: "call_cut", name: "bash", deltas: []string{`{"command":"ec`}}}
	wholeTool := []*testGatewayToolCall{{id: "call_whole", name: "bash", deltas: []string{`{"command":"ls"}`}}}
	cut := map[string]string{"chat": "length", "messages": "max_tokens", "responses": "incomplete: max_output_tokens"}
	stopped := map[string]string{"chat": "stop", "messages": "end_turn", "responses": "completed"}
	called := map[string]string{"chat": "tool_calls", "messages": "tool_use", "responses": "completed"}
	cases := []struct {
		name string
		// the request's own maximum, 0 for none
		maximum int
		tools   []*testGatewayToolCall
		usage   *InferUsage
		endings map[string]string
	}{
		{name: "at the request's maximum", maximum: 1000, usage: &InferUsage{InputTokens: 10, OutputTokens: 1000}, endings: cut},
		{name: "a tool call at the request's maximum", maximum: 1000, tools: cutTool, usage: &InferUsage{InputTokens: 10, OutputTokens: 1000}, endings: cut},
		{name: "one short of the request's maximum", maximum: 1000, usage: &InferUsage{InputTokens: 10, OutputTokens: 999}, endings: stopped},
		{name: "at the model's maximum", usage: &InferUsage{InputTokens: 10, OutputTokens: modelMaximum}, endings: cut},
		{name: "one short of the model's maximum", usage: &InferUsage{InputTokens: 10, OutputTokens: modelMaximum - 1}, endings: stopped},
		{name: "the provider says so", maximum: 1000, tools: cutTool, usage: &InferUsage{InputTokens: 10, OutputTokens: 7, outputCut: true}, endings: cut},
		{name: "a whole tool call", maximum: 1000, tools: wholeTool, usage: &InferUsage{InputTokens: 10, OutputTokens: 7}, endings: called},
		{name: "no usage", maximum: 1000, endings: stopped},
	}
	fronts := []struct {
		name string
		// the member that asks the request's maximum, and one front's request without it
		member string
		body   func(stream bool, extra ...string) string
	}{
		{name: "chat", member: "max_tokens", body: func(stream bool, extra ...string) string {
			return strings.Replace(testGatewayChatBody(stream, extra...), `"max_tokens":1000,`, "", 1)
		}},
		{name: "messages", member: "max_tokens", body: func(stream bool, extra ...string) string {
			return strings.Replace(testGatewayClaudeBody(stream, extra...), `"max_tokens":32000,`, "", 1)
		}},
		{name: "responses", member: "max_output_tokens", body: testGatewayCodexBody},
	}
	for _, front := range fronts {
		for _, stream := range []bool{true, false} {
			for _, each := range cases {
				newWorld := newTestGatewayFrontWorld
				if front.name == "messages" {
					newWorld = newTestGatewayClaudeWorld
				}
				world := newWorld(t, nil)
				world.router.script(&testGatewayTurn{text: []string{"Here they"}, tools: each.tools, usage: each.usage})
				extra := []string{}
				if 0 < each.maximum {
					maximum, _ := json.Marshal(each.maximum)
					extra = append(extra, `"`+front.member+`":`+string(maximum))
				}
				body := front.body(stream, extra...)
				serve := func() (int, string) {
					switch front.name {
					case "chat":
						answer := world.serve(gatewayChatFront{}, body, nil)
						return answer.Code, answer.Body.String()
					case "messages":
						answer := world.serveMessages(world.caller, body, nil)
						return answer.Code, answer.Body.String()
					}
					answer := world.serve(gatewayResponsesFront{}, body, nil)
					return answer.Code, answer.Body.String()
				}
				status, answer := serve()
				if status != http.StatusOK {
					t.Fatalf("%s, %s, stream %v: %d %s", front.name, each.name, stream, status, answer)
				}
				if ending := testGatewayEnding(t, front.name, stream, answer); ending != each.endings[front.name] {
					t.Errorf("%s, %s, stream %v: the answer ends %q, want %q", front.name, each.name, stream, ending, each.endings[front.name])
				}
				if requests := world.router.inferred(); len(requests) != 1 || requests[0].MaxOutput != each.maximum {
					t.Fatalf("%s, %s, stream %v: the model was asked %d times, not once with the maximum %d", front.name, each.name, stream, len(requests), each.maximum)
				}
				if _, _, ends := world.recorder.snapshot(); len(ends) != 1 || ends[0].Outcome != GatewayRecordCompleted {
					t.Errorf("%s, %s, stream %v: recorded %+v", front.name, each.name, stream, ends)
				}
			}
		}
	}
}
