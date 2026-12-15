//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A native paid request and its readable or unread accounting record must
// identify the same subject. The live handle still controls the search limit.
func TestHarnessWebSearchUsesBillingSubject(t *testing.T) {
	for _, registered := range []bool{true, false} {
		search := newTestWebSearchToolWorld(t)
		router := newHarnessScriptedRouter(t)
		world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{
			WebSearchToolName: harnessTestSpec(search.tool, true, HarnessProfileLocal),
		})
		agent := world.agent(t, &HarnessAgentSpec{Name: "reviewer", Model: harnessTestModel})
		want := agent.Id()
		if registered {
			want = NewId()
			agent.Run().billingAgentId = &want
		}
		router.script(harnessToolsCall([3]string{"paid-search", WebSearchToolName, testWebSearchToolArgs}), harnessTextCall("Found."))
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Find the fixture.", nil); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		queries := search.searcher.queries
		if len(queries) != 1 || queries[0].AgentId == nil || *queries[0].AgentId != want {
			t.Fatalf("registered=%t search had inconsistent payment attribution: %+v", registered, queries)
		}
		if len(search.tool.agentSearches[agent.Id()]) != 1 {
			t.Fatalf("registered=%t the search limit lost the live handle %s", registered, agent.Id())
		}
		calls, _ := world.record.ofKind(RecordKindToolCall)
		if len(calls) != 1 || calls[0].AgentId == nil || *calls[0].AgentId != want ||
			calls[0].RunId == nil || *calls[0].RunId != agent.Run().Id() {
			t.Fatalf("registered=%t the native search outer record cannot attribute an unread result: %+v", registered, calls)
		}
		body := harnessRecordBody(t, calls[0], &protocol.ToolCallBody{})
		accounting := &RecordQueryRow{
			Kind: RecordKindToolCall, AgentId: calls[0].AgentId, RunId: calls[0].RunId,
			Fields: map[string]any{"tool_name": body.GetToolName(), "tool_use_id": body.GetToolUseId(),
				"started_millis": body.GetStartedMillis(), "ended_millis": body.GetEndedMillis()},
		}
		searches, searchCalls := webSearchRecordedFromRows([]*RecordQueryRow{accounting})
		webSearchHarnessAuthorizations(searches, searchCalls, 1, func(Id) (map[string]*WebSearchStub, error) {
			return nil, ErrSidecarStoreAbsent
		})
		if len(searches.Unread) != 1 || searches.Unread[0].AgentId == nil ||
			*searches.Unread[0].AgentId != want || len(searches.Authorizations) != 0 {
			t.Fatalf("registered=%t losing access to the session did not defer disputes for its actual subject: %+v", registered, searches)
		}
		var readable []*WebSearchRecordedAuthorization
		sessionEntries, _ := world.record.ofKind(RecordKindSessionEntry)
		for _, draft := range sessionEntries {
			body := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
			if stub := webSearchStubsOfItem(body.GetItem())["paid-search"]; stub != nil {
				readable = append(readable, webSearchStubAuthorizations(stub)...)
			}
		}
		if len(readable) != 1 || readable[0].AgentId != want {
			t.Fatalf("registered=%t the native search payment stub disagreed with its paid query: %+v", registered, readable)
		}
	}
}
