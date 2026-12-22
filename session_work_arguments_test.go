//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestSessionPackedWorkArgumentsRestoreOnlyVerifiedObjects(t *testing.T) {
	settings := DefaultRecordBodySettings()
	keep := func(uint64) bool { return true }
	entry := sessionWorkEntryFixture("work_items", 500)
	original := canonicalSessionWorkFixture(t, entry)
	legacy, err := sessionItemDecode(original)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sessionCutParts(legacy, settings, keep); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("the opt-out path did not preserve the legacy refusal: %v", err)
	}

	item, cuts, err := sessionCutPartsWithWorkArguments(entry, settings, keep, true)
	if err != nil || len(cuts) != 1 || !sessionHasPackedWorkArguments(item) || len(item) > settings.SessionItemByteCount {
		t.Fatalf("expected one bounded packed argument part, got %d parts and %d inline bytes: %v", len(cuts), len(item), err)
	}
	part := cuts[0].part
	encoded, err := io.ReadAll(io.NewSectionReader(cuts[0].content, 0, cuts[0].content.Size()))
	if err != nil || part.GetMediaType() != sessionPartMediaType {
		t.Fatalf("the argument did not use the existing UTF-8 part format: %v", err)
	}
	pointer := part.GetPointer()
	parts := []*protocol.SessionPart{part}
	restored, err := SessionItemRestore(item, parts, map[string][]byte{pointer: encoded})
	if err != nil || !bytes.Equal(restored, original) {
		t.Fatalf("the held packed part did not recover the original typed Pi entry: %v", err)
	}
	requireLegacyPackedWorkRefusal(t, item, pointer, encoded)
	if err := sessionRequirePackedWorkArguments(item, parts, map[string][]byte{pointer: encoded}); err != nil {
		t.Fatalf("trusted replay refused authenticated bytes: %v", err)
	}
	if err := sessionRequirePackedWorkArguments(item, parts, nil); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("trusted replay admitted an unfetched packed argument: %v", err)
	}
	if _, err := SessionItemRestore(item, nil, nil); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("packed envelope without its declared parts: %v", err)
	}
	if _, err := SessionItemRestore(item, parts, map[string][]byte{pointer: []byte(`{"other":true}`)}); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("unverified replacement bytes were accepted as packed input: %v", err)
	}
	corrupted := bytes.Clone(encoded)
	index := bytes.Index(corrupted, []byte("repository-"))
	if index < 0 {
		t.Fatal("the packed fixture does not contain its expected name")
	}
	corrupted[index] = 'x'
	if err := sessionRequirePackedWorkArguments(item, parts, map[string][]byte{pointer: corrupted}); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("trusted replay admitted a same-size corrupted argument object: %v", err)
	}
	mismatched := &protocol.SessionPart{Pointer: pointer, Size: part.GetSize() + 1, Sha256: part.GetSha256(), MediaType: part.GetMediaType()}
	if err := sessionRequirePackedWorkArguments(item, []*protocol.SessionPart{mismatched}, map[string][]byte{pointer: encoded}); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("trusted replay admitted a mismatched declared size: %v", err)
	}
	mismatched.Size, mismatched.Omitted = part.GetSize(), true
	if err := sessionRequirePackedWorkArguments(item, []*protocol.SessionPart{mismatched}, map[string][]byte{pointer: encoded}); !errors.Is(err, ErrSessionNodeInvalid) {
		t.Fatalf("trusted replay admitted held bytes for an omitted part: %v", err)
	}

	reference, err := sessionPartRefText(part)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		input       map[string][]byte
		expectedArg any
	}{
		{name: "hash reference", input: map[string][]byte{pointer: reference}, expectedArg: string(reference)},
		{name: "pruned marker", input: map[string][]byte{pointer: []byte(SessionPartMarker(part))}, expectedArg: SessionPartMarker(part)},
		{name: "unfetched part", input: nil, expectedArg: SessionPartRefOf(part)},
	} {
		func(t *testing.T) {
			value, err := sessionItemDecode(original)
			if err != nil {
				t.Fatal(err)
			}
			if err := SessionPointerSet(value, pointer, tc.expectedArg); err != nil {
				t.Fatal(err)
			}
			expected := canonicalSessionWorkFixture(t, value)
			got, err := SessionItemRestore(item, parts, tc.input)
			if err != nil || !bytes.Equal(got, expected) {
				t.Fatalf("packed %s changed the existing placeholder form: %v", tc.name, err)
			}
		}(t)
	}
}

// The legacy loader replaced a held reference with a string before asking
// the Pi parser. The packed entry must remain unreadable in that path.
func requireLegacyPackedWorkRefusal(t *testing.T, item []byte, pointer string, held []byte) {
	t.Helper()
	value, err := sessionItemDecode(item)
	if err != nil {
		t.Fatal(err)
	}
	if err := SessionPointerSet(value, pointer, string(held)); err != nil {
		t.Fatal(err)
	}
	asLegacy := canonicalSessionWorkFixture(t, value)
	var entry HarnessPiEntry
	if err := json.Unmarshal(asLegacy, &entry); err == nil {
		t.Fatal("a legacy Pi reader treated a packed string as a runnable argument")
	}
}

func TestSessionPackedWorkArgumentsDoesNotChangeOrdinaryEntries(t *testing.T) {
	if DefaultSessionSettings().WorkArgumentParts {
		t.Fatal("the packed recorder format was enabled by default")
	}
	for _, name := range []string{"work_items", "unrelated_tool"} {
		value := sessionWorkEntryFixture(name, 3)
		original := canonicalSessionWorkFixture(t, value)
		item, parts, err := sessionCutPartsWithWorkArguments(value, DefaultRecordBodySettings(), func(uint64) bool { return true }, true)
		if err != nil || len(parts) != 0 || !bytes.Equal(item, original) || sessionHasPackedWorkArguments(item) {
			t.Fatalf("opt-in unexpectedly changed the small %s entry: %v", name, err)
		}
	}
	// The shape of a packed argument is not sufficient if its tool is not a native work tool.
	value := sessionWorkEntryFixture("unrelated_tool", 500)
	if _, _, err := sessionCutPartsWithWorkArguments(value, DefaultRecordBodySettings(), func(uint64) bool { return true }, true); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("an unrelated oversized argument unexpectedly used the work codec: %v", err)
	}
	// A marker collision in a valid pre-feature entry is not a recorder envelope.
	typed := sessionWorkEntryFixture("work_items", 3)
	typed[sessionWorkArgumentEnvelopeMember] = sessionWorkArgumentPartsVersion
	sessionWorkArgumentBlocks(typed)[0].block[sessionWorkArgumentEncodingMember] = sessionWorkArgumentPartsVersion
	original := canonicalSessionWorkFixture(t, typed)
	decoded, err := SessionItemRestore(original, nil, nil)
	if err != nil || !bytes.Equal(decoded, original) || sessionHasPackedWorkArguments(original) {
		t.Fatalf("a pre-feature typed message with unknown members changed: %v", err)
	}
	mixed := sessionWorkEntryFixture("work_items", 500)
	message := mixed["message"].(map[string]any)
	legacyBlock := sessionWorkArgumentBlocks(typed)[0].block
	message["content"] = append([]any{legacyBlock}, message["content"].([]any)...)
	if _, _, err := sessionCutPartsWithWorkArguments(mixed, DefaultRecordBodySettings(), func(uint64) bool { return true }, true); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("a neighboring work call reinterpreted a pre-feature block marker: %v", err)
	}
}

func sessionWorkEntryFixture(toolName string, itemCount int) map[string]any {
	items := make([]any, itemCount)
	for i := range items {
		items[i] = map[string]any{"id": fmt.Sprintf("r%d", i+1), "name": fmt.Sprintf("repository-%d", i+1), "state": "todo"}
	}
	return map[string]any{
		"type": "message", "id": "12345678", "parentId": nil, "timestamp": "2026-12-05T00:00:00.000Z",
		"message": map[string]any{
			"role": "assistant",
			"content": []any{map[string]any{
				"type": "toolCall", "id": "work-1", "name": toolName,
				"arguments": map[string]any{"step": "migrate", "total": itemCount, "items": items},
			}},
		},
	}
}

func canonicalSessionWorkFixture(t *testing.T, value any) []byte {
	t.Helper()
	item, err := sessionCanonical(value)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

// Reopen must reuse the sealed part representation for recorded hashes even
// though its live entry holds the decoded arguments.
func TestSessionPackedWorkReopenedHashKeepsSignedPartReferences(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	// A same-name stand-in cannot commit the native first plan. Keep the
	// actual write gate and exercise both packed updates against that plan.
	tools := map[string]*HarnessToolSpec{
		AgentToolWorkPlan:  harnessToolSpecs[AgentToolWorkPlan],
		AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
	}
	world := newHarnessRecordTestWorld(t, router, tools)
	world.sessions.settings.WorkArgumentParts = true
	openRuns := newHarnessTestOpenRuns()
	world.harness.openRuns = openRuns
	// A native report can still be throttled on the frozen clock at Close.
	t.Cleanup(func() {
		world.clock.Advance(max(world.harness.settings.WorkUpdateMinInterval, DefaultHarnessSettings().WorkUpdateMinInterval))
	})
	names := []string{AgentToolWorkPlan, AgentToolWorkItems}
	agent := world.agent(t, &HarnessAgentSpec{Name: "fixture-work", Tools: names}).(*harnessAgent)
	log := harnessCollect(t, agent)

	entry := sessionWorkEntryFixture(AgentToolWorkItems, 500)
	block := sessionWorkArgumentBlocks(entry)[0].block
	arguments := canonicalSessionWorkFixture(t, block["arguments"])
	block["arguments"].(map[string]any)["step"] = "unknown"
	rejectedArguments := canonicalSessionWorkFixture(t, block["arguments"])
	router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Migrate repos","done":"All repositories have migrated.","first_pass":["migrate"],"deadline":"propose","estimate":12,"steps":[{"id":"migrate","title":"Migrate","state":"doing","estimate":12}]}`}),
		harnessToolsCall([3]string{"items", AgentToolWorkItems, string(arguments)}),
		harnessToolsCall([3]string{"rejected", AgentToolWorkItems, string(rejectedArguments)}),
		harnessTextCall("ready"),
	)
	if err := agent.Prompt(ctx, "Record the migration.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		t.Fatalf("the packed run did not settle normally: %s", reason)
	}
	if harnessToolResultOf(t, events, "plan").IsError() {
		t.Fatal("the native plan did not admit the packed updates")
	}
	if harnessToolResultOf(t, events, "items").IsError() || !harnessToolResultOf(t, events, "rejected").IsError() {
		t.Fatal("the fixture did not record one accepted and one rejected packed call")
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	args := &HarnessRenderArgs{
		RunId: agent.run.Id(), InputNodeId: agent.leafNodeId, SystemNodeId: agent.systemNodeId, Model: harnessTestModel,
	}
	sent, err := world.journal.Render(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	oldContext := world.journal.callContext(args.RunId, args.InputNodeId)
	if oldContext == nil || oldContext.GetRenderer() != sessionRendererHarnessWorkParts || !oldContext.GetExact() {
		t.Fatal("the original call did not use the packed record renderer")
	}

	path, err := world.journal.pathWithLock(args.RunId, args.InputNodeId)
	if err != nil {
		t.Fatal(err)
	}
	suppressRejected := true
	reader := testHarnessPackedRunReader(func(_ context.Context, runId Id) ([]*HarnessJournalNode, error) {
		nodes := make([]*HarnessJournalNode, 0, len(path))
		for _, along := range path {
			read := &SessionReadNode{Flagged: along.node.Tainted, Body: &protocol.SessionEntryBody{
				Item: along.journaled.Item, Parts: along.journaled.Parts, Marks: uint32(along.node.Marks),
				Redactions: uint32(along.journaled.Redactions), Stubs: uint32(along.journaled.Stubs),
			}}
			if sessionHasPackedWorkArguments(along.journaled.Item) {
				if len(along.journaled.Parts) != 1 {
					return nil, fmt.Errorf("the packed entry did not store exactly one part")
				}
				part := along.journaled.Parts[0]
				call := along.node.Entry.Message().ToolCalls()[0]
				if call.Id != "rejected" || !suppressRejected {
					encoded, err := CanonicalJson(call.Arguments)
					if err != nil {
						return nil, err
					}
					read.PartBytes = map[string][]byte{part.GetPointer(): encoded}
				}
			}
			node, err := harnessReopenReadNode(runId, read, read)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, node)
		}
		return nodes, nil
	})
	reopened := newHarnessSessionJournal(func() (harnessSessionStore, error) { return world.sessions, nil })
	restarted, err := NewHarness(&HarnessArgs{
		Router: router, Journal: reopened, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	t.Cleanup(func() {
		world.clock.Advance(max(restarted.settings.WorkUpdateMinInterval, DefaultHarnessSettings().WorkUpdateMinInterval))
	})
	if restored, err := restarted.Reopen(ctx); len(restored) != 0 || !errors.Is(err, ErrHarnessReopenUnread) {
		t.Fatalf("a missing rejected-call argument admitted a live reopen: %d runs, %v", len(restored), err)
	}
	suppressRejected = false
	restored, err := restarted.Reopen(ctx)
	if err != nil || len(restored) != 1 || restored[0].Id() != agent.Id() || restored[0].Run().Id() != agent.Run().Id() {
		t.Fatalf("the complete record did not reopen its old run: %d runs, %v", len(restored), err)
	}
	replayed, err := reopened.Render(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	newContext := reopened.callContext(args.RunId, args.InputNodeId)
	if newContext == nil || newContext.GetRenderer() != oldContext.GetRenderer() ||
		!newContext.GetExact() || !bytes.Equal(oldContext.GetRequestSha256(), newContext.GetRequestSha256()) {
		t.Fatal("reopen changed the committed request hash or lost its renderer")
	}
	beforeHash, err := SessionRequestSha256Of(sent)
	if err != nil {
		t.Fatal(err)
	}
	afterHash, err := SessionRequestSha256Of(replayed)
	if err != nil || afterHash != beforeHash {
		t.Fatalf("reopen changed the actual model request: %v", err)
	}
	router.script(harnessTextCall("Resumed."))
	log = harnessCollect(t, restored[0])
	if err := restored[0].Prompt(ctx, "Continue with this plan.", nil); err != nil {
		t.Fatal(err)
	}
	events = log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		t.Fatalf("the next real model turn on the reopened run did not settle: %s", reason)
	}
	if err := restored[0].WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := router.made()
	wantById := map[string][]byte{"items": arguments, "rejected": rejectedArguments}
	for _, message := range requests[len(requests)-1].Messages {
		for _, call := range message.ToolCalls {
			if want := wantById[call.Id]; want != nil {
				got, err := CanonicalJson([]byte(call.Arguments))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("the next model turn lost the original object for %s: %v", call.Id, err)
				}
				delete(wantById, call.Id)
			}
		}
	}
	if len(wantById) != 0 {
		t.Fatal("the next model turn lost a packed work call")
	}
}

type testHarnessPackedRunReader func(ctx context.Context, runId Id) ([]*HarnessJournalNode, error)

func (self testHarnessPackedRunReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	return self(ctx, runId)
}

// Context validates the format without replacing raw part references. The
// logical request and signed-reference hash are separate.
func TestSessionPackedWorkRendererContextHashAndSend(t *testing.T) {
	value := sessionWorkEntryFixture("work_items", 500)
	original := canonicalSessionWorkFixture(t, value)
	item, cuts, err := sessionCutPartsWithWorkArguments(value, DefaultRecordBodySettings(), func(uint64) bool { return true }, true)
	if err != nil || len(cuts) != 1 {
		t.Fatalf("prepare renderer fixture: %d parts, %v", len(cuts), err)
	}
	part := cuts[0].part
	encoded, err := io.ReadAll(io.NewSectionReader(cuts[0].content, 0, cuts[0].content.Size()))
	if err != nil {
		t.Fatal(err)
	}
	ordinaryItem := canonicalSessionWorkFixture(t, map[string]any{
		"type": "message", "id": "87654321", "parentId": nil, "timestamp": "2026-12-05T00:00:00.000Z",
		"message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "Continue the migration."}}},
	})
	ordinary := &SessionRenderNode{NodeId: NewId(), Type: SessionNodeMessage, Item: ordinaryItem}
	packed := &SessionRenderNode{NodeId: NewId(), Type: SessionNodeMessage, Item: item, Parts: []*protocol.SessionPart{part}}
	path := []*SessionRenderNode{ordinary, packed}
	legacy, err := SessionRendererOf(SessionRendererHarness1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Context(path, nil, nil); !errors.Is(err, ErrSessionRenderRefused) {
		t.Fatalf("legacy Context did not refuse the packed source: %v", err)
	}
	renderer, err := SessionRendererOf(sessionRendererHarnessWorkParts)
	if err != nil {
		t.Fatal(err)
	}
	input, err := renderer.Context(path, nil, nil)
	if err != nil || len(input.Nodes) != 2 || !bytes.Equal(input.Nodes[1].Item, item) {
		t.Fatalf("packed Context did not preserve its raw source envelope: %v", err)
	}
	if _, err := SessionRenderRequest(renderer, input); !errors.Is(err, ErrSessionRenderRefused) {
		t.Fatalf("live send accepted an unfetched packed argument: %v", err)
	}
	reference, err := sessionPartRefText(part)
	if err != nil {
		t.Fatal(err)
	}
	packed.PartBytes = map[string][]byte{part.GetPointer(): reference}
	if _, err := SessionRenderRequest(renderer, input); !errors.Is(err, ErrSessionRenderRefused) {
		t.Fatalf("live send accepted a hash reference in place of held bytes: %v", err)
	}
	packed.PartBytes[part.GetPointer()] = encoded
	actual, err := SessionRenderRequest(renderer, input)
	if err != nil {
		t.Fatal(err)
	}
	originalNode := &SessionRenderNode{NodeId: packed.NodeId, Type: SessionNodeMessage, Item: original}
	raw, err := legacy.Context([]*SessionRenderNode{ordinary, originalNode}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := SessionRenderRequest(legacy, raw)
	if err != nil {
		t.Fatal(err)
	}
	wantSha, err := SessionRequestSha256Of(expected)
	if err != nil {
		t.Fatal(err)
	}
	if gotSha, err := SessionRequestSha256Of(actual); err != nil || gotSha != wantSha {
		t.Fatalf("the packed request changed logical arguments: %v", err)
	}

	placeholder, err := sessionItemDecode(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := SessionPointerSet(placeholder, part.GetPointer(), string(reference)); err != nil {
		t.Fatal(err)
	}
	raw.Nodes[1].Item = canonicalSessionWorkFixture(t, placeholder)
	wantReferenceSha, err := SessionRequestSha256(legacy, raw)
	if err != nil {
		t.Fatal(err)
	}
	if gotReferenceSha, err := SessionRequestSha256(renderer, input); err != nil || gotReferenceSha != wantReferenceSha {
		t.Fatalf("the packed request changed the signed hash placeholder: %v", err)
	}
}

// A new continuation can still show the design's deliberate historical
// marker. It does not reopen the old run or re-apply that work call.
func TestSessionPackedWorkContinueKeepsPrunedMarker(t *testing.T) {
	item, cuts, err := sessionCutPartsWithWorkArguments(sessionWorkEntryFixture("work_items", 500),
		DefaultRecordBodySettings(), func(uint64) bool { return true }, true)
	if err != nil || len(cuts) != 1 {
		t.Fatalf("pack continue fixture: %v", err)
	}
	part := cuts[0].part
	read := &SessionReadNode{Body: &protocol.SessionEntryBody{
		NodeId: NewId().Bytes(), Type: uint32(SessionNodeMessage), Item: item,
		Parts: []*protocol.SessionPart{part},
	}}
	path := []*sessionContinueNode{{read: read, itemNode: read}}
	if err := sessionContinueEntries(path); err != nil {
		t.Fatal(err)
	}
	_, selected, err := sessionContinueContext(path)
	if err != nil || len(selected) != 1 || len(selected[0].pruned) != 1 {
		t.Fatalf("a continued run lost the historical work node or its prune count: %v", err)
	}
	calls := selected[0].entry.Message().ToolCalls()
	var marker string
	if len(calls) != 1 || json.Unmarshal(calls[0].Arguments, &marker) != nil || marker != SessionPartMarker(part) {
		t.Fatal("the continuation did not retain the deliberate historical marker")
	}
}
