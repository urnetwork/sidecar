//go:build !ios_extension && !sidecar_http && !js

// A missing optional service or an unattended disclosure affects its
// own call. The remaining results still reach the next turn (§34.6).

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Exercise several independent failures and successful reads in one batch.
func TestHarnessOptionalServices(t *testing.T) {
	for _, search := range []*WebSearchError{
		webSearchRefusal(WebSearchCodeUnavailable, nil, "the gateway answered 503"),
		webSearchRefusal(WebSearchCodeDisclosureRequired, nil, "search:parallel needs attention"),
	} {
		t.Run(search.Code, func(t *testing.T) {
			router := newHarnessScriptedRouter(t)
			failure := serviceRefusal(ServiceCodeUnreachable, errors.New("private transport URL"), "the service did not answer")
			tools := map[string]*HarnessToolSpec{}
			calls := [][3]string{}
			expected := map[string]string{}
			for _, example := range []struct {
				name string
				text string
				err  error
			}{
				{name: WebSearchToolName, text: search.Code, err: search},
				{name: "rg", text: "repo answer", err: nil},
				{name: "evs_read", text: "store answer", err: nil},
				{name: ServiceToolCall, text: "Google", err: serviceUnavailableError(failure, "work", "Google")},
				{name: "calendar_list", text: "calendar answer", err: nil},
				{name: "ssh_exec", text: "enclave", err: errors.New("the enclave is unavailable")},
			} {
				tools[example.name] = harnessLoopTool(example.name, "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
					if example.err != nil {
						return nil, example.err
					}
					return &HarnessToolResult{Text: example.text, Trust: HarnessToolTrusted}, nil
				})
				id := "call_" + example.name
				calls = append(calls, [3]string{id, example.name, "{}"})
				expected[id] = example.text
			}
			world := newHarnessTestWorld(t, router, tools, nil)
			router.script(harnessToolsCall(calls...), harnessTextCall("I used the repo and calendar. The remote checks are still open."))
			agent := world.agent(t, nil)
			log := harnessCollect(t, agent)
			if err := agent.Prompt(t.Context(), "Check the repo and services.", nil); err != nil {
				t.Fatal(err)
			}
			events := log.until(t, HarnessEventAgentSettled)
			if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
				t.Fatalf("run stopped with %s", reason)
			}
			requests := router.made()
			if len(requests) != 2 {
				t.Fatalf("got %d requests", len(requests))
			}
			for _, message := range requests[1].Messages {
				if message.Role != InferRoleTool {
					continue
				}
				want, ok := expected[message.ToolCallId]
				if !ok || !strings.Contains(message.Text(), want) || strings.Contains(message.Text(), "private transport URL") {
					t.Fatalf("unexpected tool result %q for %q", message.Text(), message.ToolCallId)
				}
				delete(expected, message.ToolCallId)
			}
			if len(expected) != 0 {
				t.Fatalf("missing results %v", expected)
			}
		})
	}
}
