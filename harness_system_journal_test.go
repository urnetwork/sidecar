//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The default profile fits the model's tool budget, but its collection of short schema members cannot be moved into
// text parts. Every tool still reaches the model, and the recorded patches rebuild the same request.
func TestHarnessLargeInitialToolSetJournalsAndRebuilds(t *testing.T) {
	ctx := t.Context()
	model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)
	model.ContextWindow = 32 * 1024
	model.MaxOutput = 8 * 1024
	router := newHarnessScriptedRouter(t, model)
	toolSpecs, toolDeclarations := testHarnessLargeSystemTools(t)
	world := newHarnessRecordTestWorld(t, router, toolSpecs)
	skillText, err := SkillText(SkillProfileLocal)
	if err != nil {
		t.Fatal(err)
	}
	world.skill.text = skillText
	const instructions = "Track every rehearsal decision."
	sections := []*HarnessPiSection{{Name: "skill", Text: skillText}, {Name: "instructions", Text: instructions}}
	system := NewHarnessPiSystemMessage(sections, toolDeclarations, world.clock.Now().UnixMilli())
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", world.clock.Now(), system)
	item, err := entry.Json()
	if err != nil {
		t.Fatal(err)
	}
	refusedRun := &SessionRun{RunId: NewId()}
	written, err := world.sessions.Journal(ctx, refusedRun, &SessionNode{Key: entry.Id(), Type: SessionNodeMessage, Item: item})
	if len(written) != 0 || !errors.Is(err, ErrSessionNodeRefused) || !strings.Contains(err.Error(), "past its cap") {
		t.Fatalf("the unsplit system item must hit the real journal cap: %d writes, %v", len(written), err)
	}
	state, err := world.sessions.runState(refusedRun.RunId)
	if err != nil {
		t.Fatal(err)
	}
	if state.hourByteCount != 0 {
		t.Errorf("the refused item charged %d bytes to the run's hour", state.hourByteCount)
	}
	if len(world.record.kinds()) != 0 {
		t.Fatal("the refused item wrote entries before it fit")
	}

	router.script(harnessTextCall("The schedule is ready."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "rehearsal-planner", Instructions: instructions})
	events := harnessCollect(t, agent)
	if err := agent.Prompt(ctx, "Finish the rehearsal schedule.", nil); err != nil {
		t.Fatal(err)
	}
	turnEvents := events.until(t, HarnessEventAgentSettled)
	settled := turnEvents[len(turnEvents)-1]
	if reason := harnessStopReason(settled); reason != HarnessStopEnded {
		t.Fatalf("the agent did not finish: %s", reason)
	}
	requests := router.made()
	if len(requests) != 1 || len(requests[0].Tools) != len(toolDeclarations) {
		t.Fatalf("the default profile did not dispatch all %d tools in one call: %d calls", len(toolDeclarations), len(requests))
	}
	for i, tool := range requests[0].Tools {
		want := toolDeclarations[i]
		if tool.Name != want.Name || tool.Description != want.Description || !bytes.Equal(tool.Schema, want.Parameters) {
			t.Fatalf("tool %d did not keep its name, description, or schema: %s", i, tool.Name)
		}
	}
	// the run's cache salt line comes first (infer_cache_salt.go), then the system text as recorded; the agent's own
	// instructions open its first message, after the shared head (entry 25 §50.4, D-CACHE-5)
	if saltLine, text := InferCacheSaltCut(requests[0].Messages[0].Text()); saltLine == "" || text != agent.(*harnessAgent).toolSet.ownText(skillText+"\n\n"+harnessStrongLimits) ||
		len(requests[0].Messages) < 2 || requests[0].Messages[1].Role != InferRoleUser || requests[0].Messages[1].Text() != instructions {
		t.Fatal("the original skill and instructions did not reach the model in their places")
	}

	view, systemNodeIds := testHarnessSystemRunView(t, world, agent.Run().Id())
	if len(systemNodeIds) < 2 || len(view.Calls) != 1 {
		t.Fatalf("want multiple bounded system messages and one model call, got %d system messages and %d calls", len(systemNodeIds), len(view.Calls))
	}
	call := view.Calls[0]
	if finalSystemId := recordIdOf(call.Body.GetContext().GetSystemNodeId()); finalSystemId != systemNodeIds[len(systemNodeIds)-1] {
		t.Fatal("the model call did not name the last system patch")
	}
	rebuilt, err := SessionRebuild(ctx, &SessionRebuildArgs{Run: view, Call: call})
	if err != nil || rebuilt.Check != SessionCheckVerified || !rebuilt.Exact || rebuilt.Request == nil {
		t.Fatalf("the split system did not rebuild exactly: %v, %v", rebuilt, err)
	}
	sentHash, err := SessionRequestSha256Of(requests[0])
	if err != nil {
		t.Fatal(err)
	}
	rebuiltHash, err := SessionRequestSha256Of(rebuilt.Request)
	if err != nil || rebuiltHash != sentHash {
		t.Fatalf("the rebuilt request differs from what the model read: %v", err)
	}

	ordinary := world.agent(t, &HarnessAgentSpec{Name: "rehearsal-notes", Tools: []string{toolDeclarations[0].Name}})
	_, ordinarySystemNodeIds := testHarnessSystemRunView(t, world, ordinary.Run().Id())
	if len(ordinarySystemNodeIds) != 1 {
		t.Fatalf("the small tool set used %d system messages, wanted one", len(ordinarySystemNodeIds))
	}
}

// A declaration too large even by itself must leave no partial journal when its predecessor would fit.
func TestHarnessUnrecordableToolDoesNotWritePartialSystem(t *testing.T) {
	model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)
	model.ContextWindow = 32 * 1024
	model.MaxOutput = 8 * 1024
	router := newHarnessScriptedRouter(t, model)
	first := &harnessTestTool{name: "rehearsal_notes", description: "Read the current rehearsal notes."}
	last := &harnessTestTool{
		name: "rehearsal_plan", schema: testHarnessSystemSchema(t, 500),
		description: strings.Repeat("Check a rehearsal detail in the plan. ", 10),
	}
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{
		first.Name(): harnessTestSpec(first, true, HarnessProfileLocal),
		last.Name():  harnessTestSpec(last, true, HarnessProfileLocal),
	})
	agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "rehearsal-planner", Model: harnessTestModel})
	if agent != nil || !errors.Is(err, ErrSessionNodeRefused) || !strings.Contains(err.Error(), "past its cap") {
		t.Fatalf("an individually unrecordable declaration must refuse the start: %v", err)
	}
	if kinds := world.record.kinds(); len(kinds) != 0 {
		t.Errorf("an unrecordable last declaration left a partial run: %v", kinds)
	}
	if requests := router.made(); len(requests) != 0 {
		t.Errorf("a failed start made %d model calls", len(requests))
	}
	if len(world.skill.registrations) != 1 {
		t.Fatal("the start failed before the model admitted its tools")
	}
	state, err := world.sessions.runState(world.skill.registrations[0].RunId)
	if err != nil {
		t.Fatal(err)
	}
	if state.hourByteCount != 0 {
		t.Errorf("a failed system start charged %d bytes", state.hourByteCount)
	}
}

// The system messages that a run starts with journal whole, with no text set apart, in both strengths and with every skill
// of the release listed: a run of a few words then needs no blob, and past a full history share it waits whole on its
// device. Every tool is declared once, in order.
func TestHarnessSystemMessagesNeedNoBlob(t *testing.T) {
	skillText, err := SkillText(SkillProfileLocal)
	if err != nil {
		t.Fatal(err)
	}
	set := []*SidecarSkill{}
	for _, skill := range sidecarSkills() {
		set = append(set, &skill)
	}
	list, err := harnessSkillReadSkill(set)
	if err != nil || list == nil {
		t.Fatalf("the list of the release's skills: %v", err)
	}
	settings := DefaultHarnessSettings()
	limit := DefaultRecordBodySettings().SessionItemByteCount
	for _, strength := range []HarnessStrength{HarnessStrengthStrong, HarnessStrengthWeak} {
		for _, descriptionByteCount := range []int{100, 700, 3000, 9000} {
			tools := []*HarnessPiTool{}
			for i := range 30 {
				tools = append(tools, &HarnessPiTool{Name: fmt.Sprintf("rehearsal_check_%02d", i), Description: strings.Repeat("d", descriptionByteCount),
					Parameters: json.RawMessage(`{"type":"object"}`)})
			}
			sections := harnessStrengthSections(strength, "", harnessThreadsTaught+"\n\n"+skillText, &harnessToolSet{names: []string{harnessToolToolsLoad}, skills: []*HarnessToolSkill{list}}, "", false)
			entries := harnessPiSystemEntries("", sections, harnessPiSystemToolRuns(sections, tools, settings.SystemToolByteCount), time.UnixMilli(1_700_000_000_000))
			names := []string{}
			for i, entry := range entries {
				item, err := entry.Json()
				if err != nil {
					t.Fatal(err)
				}
				if limit < len(item) {
					t.Errorf("%s, tools of %d bytes: system message %d is an item of %d bytes, past %d", strength, descriptionByteCount, i, len(item), limit)
				}
				added := []*HarnessPiTool{}
				entry.Message().object.decode("toolsAdded", &added)
				for _, tool := range added {
					names = append(names, tool.Name)
				}
			}
			if len(names) != len(tools) || !slices.IsSorted(names) {
				t.Errorf("%s, tools of %d bytes: the messages declare %q", strength, descriptionByteCount, names)
			}
		}
	}
}

func testHarnessLargeSystemTools(t *testing.T) (map[string]*HarnessToolSpec, []*HarnessPiTool) {
	t.Helper()
	schema := testHarnessSystemSchema(t, 55)
	specs := map[string]*HarnessToolSpec{}
	declarations := []*HarnessPiTool{}
	for i := range 10 {
		name := fmt.Sprintf("rehearsal_check_%02d", i)
		tool := &harnessTestTool{name: name, description: "Review the rehearsal details for this section.", schema: schema}
		specs[name] = harnessTestSpec(tool, true, HarnessProfileLocal)
		declarations = append(declarations, &HarnessPiTool{Name: name, Description: tool.Description(), Parameters: json.RawMessage(testHarnessJobDeclaration(t, schema))})
	}
	return specs, declarations
}

func testHarnessSystemSchema(t *testing.T, propertyCount int) []byte {
	t.Helper()
	properties := map[string]any{}
	for i := range propertyCount {
		properties[fmt.Sprintf("rehearsal_field_%02d", i)] = map[string]string{"type": "string"}
	}
	schema, err := sessionCanonical(map[string]any{"properties": properties, "type": "object"})
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// Builds a view from what the real journal wrote to the fixture ledger and rechecks every body's shape,
// contents, and parent hash before taking any part bytes.
func testHarnessSystemRunView(t *testing.T, world *harnessRecordTestWorld, runId Id) (*SessionRunView, []Id) {
	t.Helper()
	view := &SessionRunView{RunId: runId, nodeIds: map[Id]*SessionReadNode{}}
	var systemNodeIds []Id
	blobDrafts, blobRefs := world.record.ofKind(RecordKindSessionBlob)
	blobs := map[Id]*protocol.SessionBlobBody{}
	for i, draft := range blobDrafts {
		if draft.RunId == nil || *draft.RunId != runId {
			continue
		}
		// The journal streams the piece outside its protobuf metadata. Serialize both as the writer does.
		if draft.BodyContent == nil {
			t.Fatal("the session blob draft has no content stream")
		}
		encoded, source, err := draft.bodySource()
		if err == nil && source != nil {
			encoded, err = RecordStreamBytes(source)
		}
		if err != nil {
			t.Fatalf("serialize the recorded blob draft: %v", err)
		}
		blob := &protocol.SessionBlobBody{}
		if err := proto.Unmarshal(encoded, blob); err != nil {
			t.Fatalf("decode the recorded blob body: %v", err)
		}
		blobs[blobRefs[i].EntryId] = blob
	}
	nodeDrafts, nodeRefs := world.record.ofKind(RecordKindSessionEntry)
	for i, draft := range nodeDrafts {
		if draft.RunId == nil || *draft.RunId != runId {
			continue
		}
		body := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		checks := &SessionNodeCheckArgs{}
		if len(body.GetParentNodeId()) != 0 {
			parent := view.nodeIds[recordIdOf(body.GetParentNodeId())]
			if parent == nil {
				t.Fatal("a session entry preceded its parent")
			}
			checks.ParentChainSha256 = parent.Body.GetChainSha256()
		}
		if err := SessionNodeCheck(body, checks); err != nil {
			t.Fatalf("the stored session node failed its format or hash checks: %v", err)
		}
		ref := nodeRefs[i]
		node := &SessionReadNode{EntryId: ref.EntryId, State: RecordEntryLive, Body: body, PartBytes: map[string][]byte{}}
		for _, part := range body.GetParts() {
			var pieces []*protocol.SessionBlobBody
			for _, blobId := range part.GetBlobEntryIds() {
				pieces = append(pieces, blobs[recordIdOf(blobId)])
			}
			content, err := SessionPartAssemble(part, pieces)
			if err != nil {
				t.Fatalf("restoring a recorded part at %s: %v", part.GetPointer(), err)
			}
			node.PartBytes[part.GetPointer()] = content
		}
		view.Nodes = append(view.Nodes, node)
		nodeId := recordIdOf(body.GetNodeId())
		view.nodeIds[nodeId] = node
		entry, err := sessionHarnessEntryOf(body.GetItem())
		if err != nil {
			t.Fatal(err)
		}
		if sessionHarnessIsSystem(entry) {
			systemNodeIds = append(systemNodeIds, nodeId)
		}
	}
	callDrafts, callRefs := world.record.ofKind(RecordKindModelCall)
	for i, draft := range callDrafts {
		if draft.RunId != nil && *draft.RunId == runId {
			view.Calls = append(view.Calls, &SessionReadCall{EntryId: callRefs[i].EntryId, Body: harnessRecordBody(t, draft, &protocol.ModelCallBody{})})
		}
	}
	return view, systemNodeIds
}
