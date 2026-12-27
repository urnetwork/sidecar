//go:build !ios_extension && !sidecar_http

package sidecar

// Tool calls of a provider that names no ids.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A provider that names no tool call ids answers two turns of one run with a plan each. Both plans are taken, so the
// two calls have ids of their own.
func TestInferProviderCallsWithoutIdsKeepEachTurnsPlan(t *testing.T) {
	arguments := func(state string) string {
		data, err := json.Marshal(map[string]any{"goal": "Fix the login page", "steps": []map[string]any{{"id": "fix", "title": "Fix it", "state": state}}})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(string(data))
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	call := func(state string) string {
		return `"tool_calls":[{"index":0,"type":"function","function":{"name":"` + AgentToolWorkPlan + `","arguments":` + arguments(state) + `}}]`
	}
	for _, provider := range []struct {
		name   string
		answer func(state string) string
	}{
		{name: "engy", answer: func(state string) string {
			return `data: {"model":"synthetic","choices":[{"index":0,"delta":{` + call(state) + `},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"
		}},
		{name: inferChutesProvider, answer: func(state string) string {
			return `{"model":"synthetic","choices":[{"index":0,"message":{` + call(state) + `},"finish_reason":"tool_calls"}]}`
		}},
	} {
		half, err := inferProviderHalfFor(provider.name, DefaultInferSettings())
		if err != nil {
			t.Fatal(err)
		}
		work, settings := &agentWorkRun{}, DefaultAgentWorkSettings()
		for i, state := range []string{"doing", "done"} {
			var planned *InferToolCall
			_, err := half.ReadStream(t.Context(), &InferProviderAnswer{StatusCode: http.StatusOK, ProviderModelId: "synthetic",
				Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: strings.NewReader(provider.answer(state))}, func(event *InferEvent) {
				if event.Kind == InferEventToolCallEnd {
					planned = event.ToolCall
				}
			})
			if err != nil || planned == nil || planned.Id == "" {
				t.Fatalf("%s's turn %d gives the call %+v: %v", provider.name, i+1, planned, err)
			}
			update, err := decodeAgentWorkUpdate(planned.Name, []byte(planned.Arguments), settings)
			if err != nil {
				t.Fatal(err)
			}
			if revision, err := work.apply(t.Context(), planned.Id, update, time.Unix(int64(i), 0), settings); err != nil || revision != uint64(i+1) {
				t.Fatalf("%s's plan %d, called %s, is revision %d: %v", provider.name, i+1, planned.Id, revision, err)
			}
		}
	}
}
