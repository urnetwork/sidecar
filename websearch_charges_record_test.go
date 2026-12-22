//go:build !ios_extension && !sidecar_http && !js

// The device's check of kind-6 charges over a record its member's other device wrote (websearch_charges.go;
// SRCH-M13-12): a tool_call is a raw kind, which record_query lists as a stub, and the check reads each one's fields.
// External, on session_journal_test.go's world.

package sidecar_test

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The stub of a synthetic search paid once under requestId and charged to agentId.
func testWebSearchPaidStub(t *testing.T, requestId sidecar.Id, agentId sidecar.Id, minuteS int64) []byte {
	t.Helper()
	payment := &sidecar.WebSearchPayment{RequestId: requestId[:], Attempt: 1, Nonce: make([]byte, 32), MinuteS: minuteS}
	stub, err := sidecar.NewWebSearchPaymentStub("synthetic objective", []string{"synthetic keyword query"}, "fast", &agentId,
		[]*sidecar.WebSearchPayment{payment}).Json()
	if err != nil {
		t.Fatal(err)
	}
	return stub
}

// Another device of the member reads each paid search the vault holds: a Harness call's payment from its run's session
// and an MCP call's from its entry. A Harness call that failed after paying keeps no stub, so its span alone is unread.
func TestWebSearchChargeRecordsReadToolCalls(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	recorder := newTestSessionRecorder(t, world)
	agentId, mcpAgentId := *recorder.run.AgentId, sidecar.NewId()
	nativeId, mcpId := sidecar.NewId(), sidecar.NewId()
	now := world.world.clock.Now()
	minuteS := now.UTC().Truncate(time.Minute).Unix()

	system := recorder.message("", testSessionRebuildSystem("Help."), "")
	recorder.journal(sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), system, recorder.now(),
		testSessionRebuildResult("call_paid", sidecar.WebSearchToolName, "Result one.")), sidecar.WebSearchToolName,
		&sidecar.SessionToolResult{Name: sidecar.WebSearchToolName, BuiltIn: true, KeepFalse: true,
			SearchStub: testWebSearchPaidStub(t, nativeId, agentId, minuteS)})
	for _, body := range []*protocol.ToolCallBody{
		{ToolName: sidecar.WebSearchToolName, ToolUseId: "call_paid"},
		{ToolName: sidecar.WebSearchToolName, ToolUseId: "call_failed"},
		{ToolName: "ur/" + sidecar.WebSearchToolName, Output: testWebSearchPaidStub(t, mcpId, mcpAgentId, minuteS)},
	} {
		body.StartedMillis, body.EndedMillis = now.UnixMilli(), now.UnixMilli()
		draft := testRecordDraftAt(sidecar.RecordKindToolCall, &recorder.run.RunId, now.UnixMilli(), body)
		if body.ToolUseId != "" {
			draft.AgentId = &agentId
		}
		testRecordAppend(t, world.record, draft)
	}

	_, record, _ := world.openOn(t, recorder.run.RunId)
	projection, err := sidecar.NewRecordProjection(&sidecar.RecordProjectionArgs{Record: record})
	if err != nil {
		t.Fatal(err)
	}
	searches, err := sidecar.WebSearchChargeRecordsForTest(t.Context(), projection, record.SessionReader(), now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	requestIdAgents := map[string]sidecar.Id{}
	for _, authorization := range searches.Authorizations {
		if authorization.MinuteS != minuteS || authorization.Attempt != 1 {
			t.Errorf("an authorization reads %+v", authorization)
		}
		requestIdAgents[authorization.RequestId] = authorization.AgentId
	}
	if len(searches.Authorizations) != 2 || requestIdAgents[hex.EncodeToString(nativeId[:])] != agentId ||
		requestIdAgents[hex.EncodeToString(mcpId[:])] != mcpAgentId {
		t.Errorf("the record's payments read as %+v", searches.Authorizations)
	}
	if len(searches.Unread) != 1 || searches.Unread[0].AgentId == nil || *searches.Unread[0].AgentId != agentId {
		t.Errorf("the unread spans %+v", searches.Unread)
	}

	// the tools' rows stay stubs
	page, err := projection.Query(t.Context(), &sidecar.RecordQueryArgs{Kinds: []sidecar.RecordKind{sidecar.RecordKindToolCall}})
	if err != nil || len(page.Rows) != 3 {
		t.Fatalf("the listing: %+v, %v", page, err)
	}
	for _, row := range page.Rows {
		if !row.Stub || row.StubReason != sidecar.RecordStubRaw || row.Fields != nil {
			t.Errorf("a listed tool call shows its body: %+v", row)
		}
	}
}
