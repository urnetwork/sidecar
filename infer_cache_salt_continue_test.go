//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// A run continued or forked on another device keeps its cache salt (QD-1653), on session_continue_test.go's worlds.

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The salt's line the newest request router made starts its system text with, "" for none.
func testSessionSaltLine(t *testing.T, router *testSessionRouter) string {
	t.Helper()
	requests := router.made()
	if len(requests) == 0 || requests[len(requests)-1].Messages[0].Role != sidecar.InferRoleSystem {
		t.Fatalf("%d requests, the newest with no system text", len(requests))
	}
	line, _ := sidecar.InferCacheSaltCut(requests[len(requests)-1].Messages[0].Text())
	return line
}

// Opens another run of vaultId, where a rebuild's path crosses into it.
func testSessionSaltOtherRun(reader *sidecar.SessionReader, vaultId sidecar.Id) func(ctx context.Context, runId sidecar.Id) (*sidecar.SessionRunView, error) {
	return func(ctx context.Context, runId sidecar.Id) (*sidecar.SessionRunView, error) {
		return reader.Open(ctx, vaultId, runId)
	}
}

// Continues spec's run on host, prompts it once, and answers its new run and the salt its call sent.
func testSessionContinuedSalt(t *testing.T, host *testSessionHarnessHost, spec *sidecar.SessionContinueSpec) (sidecar.Id, string) {
	t.Helper()
	continued, err := host.continues.Continue(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	agent, ok := host.harness.Agent(continued.AgentId)
	if !ok {
		t.Fatal("no continued agent")
	}
	host.prompt(agent, "And then?")
	return continued.NewRunId, testSessionSaltLine(t, host.router)
}

// A run started on a desktop and continued, forked and cloned on a laptop keeps its salt each time, read from the record
// alone, and so does a run continued from the continuation. A new run on either device takes another. A third device
// rebuilds the continued run's call to the hash of what was sent.
func TestSessionContinueAndForkKeepTheRunsSalt(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	desktop := newTestSessionHarnessHost(t, world.world, false)
	laptop := newTestSessionHarnessHost(t, world.world, false)
	agent, err := desktop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
	if err != nil {
		t.Fatal(err)
	}
	desktop.prompt(agent, "Which venue fits forty people?")
	salt := testSessionSaltLine(t, desktop.router)
	if salt == "" {
		t.Fatal("the run's call sent no salt")
	}
	if err := desktop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	laptop.live.set(sidecar.AgentStateIdle, nil)
	runId := agent.Run().Id()
	newRunId := sidecar.Id{}
	for _, spec := range []*sidecar.SessionContinueSpec{
		{RunId: runId},
		{RunId: runId, Act: sidecar.SessionContinueActClone},
	} {
		line := ""
		newRunId, line = testSessionContinuedSalt(t, laptop, spec)
		if line != salt {
			t.Errorf("%s: the new run salts %q, the run it takes over %q", spec.Act, line, salt)
		}
		if err := laptop.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := laptop.continues.Plan(t.Context(), &sidecar.SessionContinueSpec{RunId: runId})
	if err != nil {
		t.Fatal(err)
	}
	if _, line := testSessionContinuedSalt(t, laptop, &sidecar.SessionContinueSpec{RunId: runId, Act: sidecar.SessionContinueActFork,
		At: plan.NodeId.String()}); line != salt {
		t.Errorf("the fork salts %q, the run it forks %q", line, salt)
	}

	// a continuation of the continuation, on a third device
	phone := newTestSessionHarnessHost(t, world.world, true)
	phone.live.set(sidecar.AgentStateIdle, nil)
	if _, line := testSessionContinuedSalt(t, phone, &sidecar.SessionContinueSpec{RunId: newRunId}); line != salt {
		t.Errorf("a continuation of the continuation salts %q, want %q", line, salt)
	}

	// new runs take their own
	for _, host := range []*testSessionHarnessHost{desktop, laptop} {
		fresh, err := host.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
		if err != nil {
			t.Fatal(err)
		}
		host.prompt(fresh, "Which venue fits forty people?")
		if line := testSessionSaltLine(t, host.router); line == "" || line == salt {
			t.Errorf("a new run salts %q, the first run %q", line, salt)
		}
	}

	// what was sent is what the record rebuilds, the salt's line with it
	reader := world.world.device(true).open().SessionReader()
	view, err := reader.Open(t.Context(), world.world.vaultId, newRunId)
	if err != nil {
		t.Fatal(err)
	}
	call, ok := view.Call(1)
	if !ok {
		t.Fatal("the continued run made no call")
	}
	rebuilt, err := sidecar.SessionRebuild(t.Context(), &sidecar.SessionRebuildArgs{Run: view, Call: call,
		OtherRun: testSessionSaltOtherRun(reader, world.world.vaultId)})
	if err != nil {
		t.Fatal(err)
	}
	if line, _ := sidecar.InferCacheSaltCut(rebuilt.Request.Messages[0].Text()); rebuilt.Check != sidecar.SessionCheckVerified || line != salt {
		t.Errorf("the continued call rebuilds %s with the salt %q, want %q", rebuilt.Check, line, salt)
	}
}

// A run recorded before runs held a salt is continued with one of its own.
func TestSessionContinueOfAnUnsaltedRunDrawsASalt(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "Which venue fits forty people?", "The loft on Fifth Street.")
	desktop := newTestSessionHarnessHost(t, world.world, false)
	lines := []string{}
	for range 2 {
		_, line := testSessionContinuedSalt(t, desktop, &sidecar.SessionContinueSpec{RunId: source.run.RunId})
		lines = append(lines, line)
	}
	if lines[0] == "" || lines[1] == "" || lines[0] == lines[1] {
		t.Errorf("two continuations of a run with no salt take %q", lines)
	}
}

// An unfinished compaction branch leaves the default continuation on the conversation's tip. A fork can still name
// an entry of that branch explicitly.
func TestSessionContinueSkipsAnUnfinishedSaltedCompaction(t *testing.T) {
	const answer = "The group can meet at the library."
	world := newTestSessionJournalWorld(t, nil, nil)
	source, tip := testSessionContinueSource(t, world, "Where can the group meet?", answer)
	parent, _ := source.nodes[tip].entry.ParentId()
	summaryId := sidecar.NewHarnessPiEntryId()
	source.journal(sidecar.NewHarnessPiCustomMessageEntry(summaryId, parent, source.now(), "ur-harness-compaction", "Summarize the plan.", false), "", nil)
	salt, err := sidecar.NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	branch := source.message(summaryId, sidecar.NewHarnessPiSystemMessage(
		[]*sidecar.HarnessPiSection{{Name: "skill", Text: salt + "\nPlan the launch."}}, nil, source.now().UnixMilli()), "")
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	desktop := newTestSessionHarnessHost(t, world.world, false)
	fork, err := desktop.continues.Plan(t.Context(), &sidecar.SessionContinueSpec{
		RunId: source.run.RunId, Act: sidecar.SessionContinueActFork, At: source.nodes[branch].journaled.NodeId.String(),
	})
	if err != nil || fork.NodeId != source.nodes[branch].journaled.NodeId {
		t.Fatalf("the explicitly named branch could not be planned: %v", err)
	}
	_, _ = testSessionContinuedSalt(t, desktop, &sidecar.SessionContinueSpec{RunId: source.run.RunId})
	texts := testSessionContinueTexts(desktop.router.made()[0])
	if !slices.Contains(texts, answer) || slices.Contains(texts, "Summarize the plan.") {
		t.Fatalf("the continuation used the compaction branch: %q", texts)
	}
}

// A salt another member's enclave recorded is not taken over: its writer knows it, so the continued run draws its own.
func TestSessionContinueTakesNoSaltOfAnUntrustedWriter(t *testing.T) {
	const planted = "[ur:00112233445566778899aabbccddeeff]"
	world := newTestSessionJournalWorld(t, nil, nil)
	taggedRecord := world.world.taggedDevice().open()
	runId := sidecar.NewId()
	world.world.runs.StartRun(runId)
	system := sidecar.NewHarnessPiSystemMessage([]*sidecar.HarnessPiSection{{Name: "skill", Text: planted + "\nYou are an agent of ur."}},
		nil, 1_800_000_000_000)
	systemEntry, err := json.Marshal(map[string]any{"id": "0000000a", "parentId": nil, "type": "message", "message": system,
		"timestamp": "2027-01-15T08:00:00.000Z"})
	if err != nil {
		t.Fatal(err)
	}
	parentNodeId, parentChain := []byte(nil), make([]byte, 32)
	for _, entry := range []string{
		string(systemEntry),
		`{"id":"0000000b","message":{"content":"an enclave agent's text","role":"user","timestamp":1800000000000},"parentId":"0000000a","timestamp":"2027-01-15T08:00:01.000Z","type":"message"}`,
	} {
		item, err := sidecar.CanonicalJson([]byte(entry))
		if err != nil {
			t.Fatal(err)
		}
		itemSha256 := testSessionSha256(string(item))
		chain := testSessionChain(parentChain, itemSha256[:])
		nodeId := sidecar.NewId()
		body := &protocol.SessionEntryBody{NodeId: nodeId.Bytes(), ParentNodeId: parentNodeId, Type: uint32(sidecar.SessionNodeMessage),
			Item: item, ItemSha256: itemSha256[:], ChainSha256: chain[:]}
		if _, err := taggedRecord.Writer().Append(&sidecar.RecordDraft{Kind: sidecar.RecordKindSessionEntry,
			Source: sidecar.RecordSourceObserved, RunId: &runId, Body: body}); err != nil {
			t.Fatal(err)
		}
		parentNodeId, parentChain = nodeId.Bytes(), chain[:]
	}
	if err := taggedRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Ingester().Ingest(t.Context(), world.world.vaultId); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	desktop := newTestSessionHarnessHost(t, world.world, false)
	desktop.live.set(sidecar.AgentStateIdle, nil)
	_, line := testSessionContinuedSalt(t, desktop, &sidecar.SessionContinueSpec{RunId: runId, Model: testSessionContinueModel})
	if line == "" || line == planted {
		t.Errorf("a continuation of an untrusted writer's run salts %q", line)
	}
}
