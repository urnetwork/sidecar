//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The native session writer, a signed Weak selection and a detached system patch.
// No loader is registered and the live agent's session tip never advances to the patch.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
)

// The current registry supplies the executors. The signed journal supplies the bytes
// to compare against the prepared additions and the fresh declarations.
func TestHarnessToolsLoadRebindsSignedSystemPatches(t *testing.T) {
	ctx := t.Context()
	read := harnessTestSpec(&harnessTestTool{name: "read"}, true, HarnessProfileLocal)
	extra := &harnessTestTool{name: "report", description: "price 1", tier: HarnessToolTierWrite}
	report := harnessTestSpec(extra, true, HarnessProfileLocal)
	report.Skill = &HarnessToolSkill{Name: "reports", Text: "Use reports."}
	feature := &harnessToolsLoadAvailableTool{HarnessTool: &harnessTestTool{name: "feature"}, available: true}
	optional := harnessTestSpec(feature, true, HarnessProfileLocal)
	specs := map[string]*HarnessToolSpec{"read": read, "report": report, "feature": optional}
	native := newTestHarnessToolCeilingWorld(t, specs, nil)
	strength := newHarnessStrengthTestWorld(t)
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	host, err := NewHarness(&HarnessArgs{Settings: settings, Router: strength.router, Journal: native.journal,
		Runs: native.harness.runs, Clock: newHarnessTestClock(), Skill: &harnessTestSkill{text: harnessStrengthTestSkillText},
		WorkspaceParent: t.TempDir(), Tools: specs, TurnHooks: map[string]HarnessTurnHook{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	ceiling := []string{"read", "report", "feature"}
	started, err := host.NewAgent(ctx, &HarnessAgentSpec{Model: harnessStrengthTestWeakModel, Tools: ceiling,
		Instructions: "Close with the result.", Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	ceiling[0] = "other"
	initial, leaf, system := agent.toolSet, agent.leafNodeId, agent.systemNodeId
	if !agent.weakHarness() || !slices.Equal(initial.names, []string{"read"}) {
		t.Fatalf("startup offered %v", initial.names)
	}
	selection, err := host.modelEntry(ctx, agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	current, err := initial.prepareLoad(ctx, settings, host.tools, agent.profile, agent.spec.Tools, nil,
		harnessStrengthSkillText(HarnessStrengthWeak, harnessStrengthTestSkillText), harnessToolBudget(settings, selection.Entry))
	if err != nil {
		t.Fatal(err)
	}
	accepted := slices.Clone(agent.spec.Tools)
	patch, err := current.prepareLoadPatch(ctx, settings, host.tools, agent.profile, accepted,
		[]string{"report", "feature", "report"}, selection, HarnessStrengthWeak)
	if err != nil {
		t.Fatal(err)
	}
	accepted[0] = "other"
	selection.Entry.Remote.InputNanoUsdPerMillion++
	// the split composition's systemEntries planner is not on this line; the loop's own patch builder is
	entries := harnessPiSystemEntries(NewHarnessPiEntryId, leaf, patch.sections, harnessPiToolRuns(patch.tools, settings.SystemToolByteCount), host.clock.Now())
	if len(entries) != 2 {
		t.Fatalf("got %d system items", len(entries))
	}
	// Plant only the detached candidate. Rebinding must not adopt it or alter the last-call cache.
	for _, entry := range entries {
		if err := agent.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	runId, agentId := agent.run.Id(), agent.Id()
	tail := entries[len(entries)-1].Id()
	args := &HarnessRenderArgs{RunId: runId, AgentId: &agentId, Model: agent.currentModel(), SystemNodeId: tail, InputNodeId: tail,
		Budget: &InferBudgetRef{Kind: InferBudgetHarness, Id: agent.spec.Budget.Id}}
	snapshot, err := native.journal.renderSnapshot(args)
	if err != nil {
		t.Fatal(err)
	}
	call := snapshot.recordedContext()
	signed := native.readback(agent).signedRows(t)
	view := &SessionRunView{LogId: native.recordWorld.auth.logId, RunId: runId, nodeIds: map[Id]*SessionReadNode{}}
	for _, row := range signed {
		node := &SessionReadNode{EntryId: row.ref.EntryId, WriterSidecarId: native.recordWorld.writerId, Seq: row.ref.Seq,
			Source: RecordSource(row.header.GetSource()), Body: row.body}
		view.Nodes = append(view.Nodes, node)
		view.nodeIds[Id(row.body.GetNodeId())] = node
	}
	slices.SortFunc(view.Nodes, func(a, b *SessionReadNode) int { return int(a.Seq) - int(b.Seq) })
	// Restore the checked entries into a fresh adapter over the same sealed session index.
	nodes, err := harnessNodesFromSessionView(view, native.recordWorld.writerId)
	if err != nil {
		t.Fatal(err)
	}
	restored := newHarnessSessionJournal(func() (harnessSessionStore, error) { return native.session, nil })
	if err := restored.Reopened(ctx, runId, nodes); err != nil {
		t.Fatal(err)
	}
	replay, err := restored.renderSnapshot(args)
	if err != nil || !bytes.Equal(snapshot.requestBytes(), replay.requestBytes()) || !proto.Equal(call, replay.recordedContext()) {
		t.Fatalf("reopened journal projection differs: %v", err)
	}
	call = replay.recordedContext()
	tip := signed[tail].body
	projection := &harnessToolLoadProjection{vault: view.LogId, writer: native.recordWorld.writerId, run: runId, agent: agentId,
		input: Id(tip.GetNodeId()), system: Id(tip.GetNodeId()), chain: [sha256.Size]byte(tip.GetChainSha256()),
		saltLine: agent.saltLine, budget: agent.spec.Budget.Id}
	fresh, err := host.modelEntry(ctx, agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	// Reconstruct a new registry, with a different executable for the same declaration.
	replacement := *extra
	reportNow := harnessTestSpec(&replacement, true, HarnessProfileLocal)
	reportNow.Skill = &HarnessToolSkill{Name: "reports", Text: "Use reports."}
	registry := harnessTestRegistry(read, reportNow, optional)
	recoverSet := func() (*harnessToolSet, error) {
		return patch.rebind(ctx, settings, registry, agent.profile, agent.spec.Tools, fresh, projection, view, call)
	}
	check := func() {
		t.Helper()
		received, err := recoverSet()
		if err != nil || received == nil || !slices.Equal(received.names, agent.spec.Tools) {
			t.Fatalf("rebound catalog %v, error %v", received, err)
		}
		tool, spec, ok := received.tool("report")
		if !ok || tool != &replacement || spec != reportNow || tool.Tier() != HarnessToolTierWrite {
			t.Fatal("lost current registration")
		}
		received.declarations[0].Parameters[0] = '#'
		received.skills[0].Text = "mutated"
		if agent.leafNodeId != leaf || agent.systemNodeId != system || agent.toolSet != initial || native.journal.runs[runId].call != nil ||
			strength.check.dispatched() != 0 || !slices.Equal(initial.names, []string{"read"}) {
			t.Fatal("detached read changed the active run")
		}
	}
	check()
	repeat, err := patch.next.prepareLoadPatch(ctx, settings, registry, agent.profile, agent.spec.Tools, []string{"report"}, fresh, HarnessStrengthWeak)
	if err != nil || len(repeat.tools) != 0 || len(repeat.sections) != 0 {
		t.Fatal("a repeat produced a second patch")
	}
	fail := func(label string, want error) {
		t.Helper()
		if set, err := recoverSet(); set != nil || !errors.Is(err, want) {
			t.Fatalf("%s returned %v, error %v", label, set, err)
		}
	}
	feature.available = false
	fail("revoked feature", errHarnessToolUnavailable)
	feature.available = true
	replacement.tier = HarnessToolTierRead
	fail("changed execution tier", errHarnessToolLoadRender)
	replacement.tier = extra.tier
	replacement.description = "price 2"
	fail("new price", errHarnessToolLoadRender)
	replacement.description = extra.description
	replacement.schema = []byte("{}")
	fail("new schema", errHarnessToolLoadRender)
	replacement.schema = nil
	reportNow.Skill.Text = "Changed"
	fail("new skill", errHarnessToolLoadRender)
	reportNow.Skill.Text = report.Skill.Text
	agent.spec.Tools[2] = "other"
	fail("changed ceiling", errHarnessToolLoadSnapshot)
	agent.spec.Tools[2] = "feature"
	fresh.Entry.Remote.InputNanoUsdPerMillion++
	fail("changed model price", errHarnessToolLoadSnapshot)
	fresh.Entry.Remote.InputNanoUsdPerMillion--
	fresh.Entry.HarnessStrength = HarnessStrengthStrong
	fail("strong", errHarnessToolLoadSnapshot)
	fresh.Entry.HarnessStrength = HarnessStrengthWeak
	projection.budget = NewId()
	fail("different budget", errHarnessToolLoadRender)
	projection.budget = agent.spec.Budget.Id
	projection.maxOutput++
	fail("different output limit", errHarnessToolLoadRender)
	projection.maxOutput--
	call.Exact = false
	fail("inexact", errHarnessToolLoadRender)
	call.Exact = true
	call.RequestSha256[0] ^= 1
	fail("changed render", errHarnessToolLoadRender)
	call.RequestSha256[0] ^= 1
	// The first half of the patch has a valid render and a signed tip of its own.
	// Even a self-consistent older call cannot stand in for the active turn.
	prefixArgs := *args
	prefixArgs.InputNodeId = entries[0].Id()
	prefixArgs.SystemNodeId = prefixArgs.InputNodeId
	prefix, err := restored.renderSnapshot(&prefixArgs)
	if err != nil {
		t.Fatal(err)
	}
	complete := *projection
	firstTip := signed[prefixArgs.InputNodeId].body
	projection.input = Id(firstTip.GetNodeId())
	projection.system = projection.input
	projection.chain = [sha256.Size]byte(firstTip.GetChainSha256())
	call = prefix.recordedContext()
	fail("split prefix", errHarnessToolLoadRender)
	call = replay.recordedContext()
	*projection = complete
	projection.chain[0] ^= 1
	fail("foreign tip", errHarnessToolLoadRender)
	projection.chain[0] ^= 1
	first := view.nodeIds[Id(signed[entries[0].Id()].body.GetNodeId())]
	delete(view.nodeIds, Id(first.Body.GetNodeId()))
	fail("missing middle", errHarnessToolLoadRender)
	view.nodeIds[Id(first.Body.GetNodeId())] = first
	first.Source = RecordSourceHook
	fail("imported entry", errHarnessToolLoadRender)
	first.Source = RecordSourceObserved
	first.Untrusted = true
	fail("untrusted system", errHarnessToolLoadRender)
	first.Untrusted = false
	original := bytes.Clone(first.Body.Item)
	first.Body.Item[len(first.Body.Item)-1] ^= 1
	fail("changed signed item", errHarnessToolLoadRender)
	first.Body.Item = original
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if set, err := patch.rebind(canceled, settings, registry, agent.profile, agent.spec.Tools, fresh, projection, view, call); set != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled rebind gave %v, error %v", set, err)
	}
	check()
}
