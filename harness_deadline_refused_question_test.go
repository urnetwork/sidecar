//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"testing"
)

// A child goes on while its parent waits for the person's answer, and is refused a file meanwhile. The record of that
// stands in the parent's run after the question, and is no result of the parent's: a daemon started again still takes the
// question up, whether the record has reached the vault or not. Any other later entry shows that the turn went on.
func TestHarnessAskPersonRecoveryPassesAChildsRefusedFile(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, runs, _ := newTestRunStoreOn(t, backend)
	localStore := instance.Store(&testNetworkId)
	recordStore, err := localStore.Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	sessionStore, err := localStore.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	ingest := DefaultSidecarSettings().Ingest
	spool, err := NewSpool(localStore, ingest)
	if err != nil {
		t.Fatal(err)
	}
	streams := &harnessQuestionRecordStreams{timeMillis: clock.Now().UnixMilli()}
	record := newTestRecordBodyWorld().recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock, args.Runs, args.Streams, args.Spool = clock, sessionGatewayRunStore{runs: runs}, streams, spool
	})
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: sessionStore,
		Redactor: spool.Redactor(), Clock: clock, Ingest: ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	ctx := t.Context()
	runId, agentId := NewId(), NewId()
	run, err := NewHarnessRun(ctx, &HarnessRunArgs{RunId: runId, AgentId: agentId, Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Now()
	write := func(entry *HarnessPiEntry) *HarnessJournalNode {
		t.Helper()
		node := &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry}
		if err := journal.Journal(ctx, node); err != nil {
			t.Fatal(err)
		}
		return node
	}
	flush := func() {
		t.Helper()
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	prompt := write(NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now,
		NewHarnessPiUserMessage("Work out the figures.", nil, now.UnixMilli())))
	tail := write(NewHarnessPiMessageEntry(NewHarnessPiEntryId(), prompt.Entry.Id(), now,
		NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(&HarnessPiToolCall{
			Id: "ask", Name: HarnessToolAskPerson, Arguments: []byte(testHarnessAskArguments),
		})}, StopReason: HarnessPiStopToolUse, TimestampMs: now.UnixMilli()})))
	sealed := journal.runs[runId].keyNodes[tail.Entry.Id()].journaled
	tail.recordSequence = sealed.Entry.Seq
	tail.recorded = &sessionRecordedNode{NodeId: sealed.NodeId, ItemSha256: sealed.ItemSha256, ChainSha256: sealed.ChainSha256}
	flush()

	// the child's refused write, on the record of the agent that waits
	parent := &harnessAgent{harness: &Harness{journal: journal, settings: DefaultHarnessSettings(), clock: clock}, id: agentId, run: run,
		spec: &HarnessAgentSpec{}, lifeCtx: ctx, leafNodeId: tail.Entry.Id()}
	parent.childRefusals.add(NewId(), "a.json")
	if err := parent.recordChildRefusals(); err != nil {
		t.Fatal(err)
	}
	recorded := 0
	for _, node := range journal.runs[runId].keyNodes {
		if harnessRefusalRecorded(node.node.Entry) {
			recorded++
		}
	}
	if recorded != 1 {
		t.Fatalf("the parent's run holds %d records of the refusal, not 1", recorded)
	}
	if clear, err := journal.questionContinuationClear(ctx, tail, nil); !clear || err != nil {
		t.Fatalf("a refusal still on its way to the vault kept the question from being taken up: %t, %v", clear, err)
	}
	flush()
	if clear, err := journal.questionContinuationClear(ctx, tail, nil); !clear || err != nil {
		t.Fatalf("a refusal in the vault kept the question from being taken up: %t, %v", clear, err)
	}

	write(NewHarnessPiMessageEntry(NewHarnessPiEntryId(), tail.Entry.Id(), now, NewHarnessPiToolResultMessage("ask", HarnessToolAskPerson,
		[]*HarnessPiBlock{NewHarnessPiTextBlock("Answered.")}, nil, false, now.UnixMilli())))
	if clear, err := journal.questionContinuationClear(ctx, tail, nil); clear || err != nil {
		t.Fatalf("a result on its way to the vault was passed over: %t, %v", clear, err)
	}
	flush()
	if clear, err := journal.questionContinuationClear(ctx, tail, nil); clear || err != nil {
		t.Fatalf("a result in the vault was passed over: %t, %v", clear, err)
	}
}
