//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// context_edit through a weak agent's loop on the Sidecar's router, the signed-policy fixture and the session journal
// (harness_context_edit.go): the scripted model drops and summarizes earlier results, the next request carries the
// edited view, the record keeps both views and rebuilds each, a reopened run takes only a whole branch, and protected
// targets, a strong caller and a second edit in a turn are refused.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The page the fixture's fetch answers: four lines of outside text.
const harnessContextEditTestPage = "Changelog\nrenamed Alpha to Beta\nremoved Gamma\nend of page"

// The strength world's journal branches through the session journal under it.
func (self *harnessStrengthTestJournal) branchPath(runId Id, key string) ([]*HarnessJournalNode, error) {
	journal, ok := self.HarnessContextJournal.(harnessContextEditJournal)
	if !ok {
		return nil, errHarnessContextEditUnwired
	}
	return journal.branchPath(runId, key)
}

// Whether the session journal under it holds key.
func (self *harnessStrengthTestJournal) holdsKey(runId Id, key string) bool {
	journal, ok := self.HarnessContextJournal.(harnessContextEditJournal)
	return ok && journal.holdsKey(runId, key)
}

// Keeps a branch's node as a restart reads it back, then journals it as a copy.
func (self *harnessStrengthTestJournal) journalCopy(ctx context.Context, node *HarnessJournalNode) error {
	journal, ok := self.HarnessContextJournal.(harnessContextEditJournal)
	if !ok {
		return errHarnessContextEditUnwired
	}
	self.stateLock.Lock()
	if 0 < self.refuseAt && len(self.nodes) == self.refuseAt {
		self.refuseAt = 0
		self.stateLock.Unlock()
		return errHarnessStrengthTestJournal
	}
	self.nodes = append(self.nodes, node)
	self.stateLock.Unlock()
	return journal.journalCopy(ctx, node)
}

// A world with context_edit, a fetch from the small set that answers outside text, and git as an O tool that the
// world's missing gate refuses, so its result is an approval's outcome.
func newHarnessContextEditWorld(t *testing.T) *harnessStrengthTestWorld {
	t.Helper()
	fetch := &harnessTestTool{name: "web_fetch", execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: harnessContextEditTestPage, Trust: HarnessToolUntrusted}, nil
	}}
	push := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "git", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
			stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "ada"})
			if err != nil {
				return nil, err
			}
			return &HarnessAuthorizeRequest{Kind: SidecarActionAliasCreate, Action: stored, PolicyRisk: SidecarRiskNormal,
				AgentAskedRisk: SidecarRiskNormal, Effect: &harnessTestEffect{}}, nil
		}}}
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{
		harnessToolContextEdit: harnessToolSpecs[harnessToolContextEdit],
		"web_fetch":            harnessTestSpec(fetch, true, HarnessProfileLocal),
		"git":                  harnessTestSpec(push, true, HarnessProfileLocal),
	})
	// Keep this fixture's direct fetch and git declarations under a measured typed-tool override.
	world.measured = testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","typed_tools":true`)
	world.check.policy.setPolicy(world.measured, nil)
	return world
}

// The message of request answering callId, nil for none.
func harnessContextEditAnswer(request *InferRequest, callId string) *InferMessage {
	for _, message := range request.Messages {
		if message.Role == InferRoleTool && message.ToolCallId == callId {
			return message
		}
	}
	return nil
}

// The messages of request as JSON, to compare two renders of one view.
func harnessContextEditMessages(t *testing.T, request *InferRequest) string {
	t.Helper()
	encoded, err := json.Marshal(request.Messages)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// The run's context_edit start entries, in journal order.
func harnessContextEditStarts(world *harnessStrengthTestWorld, agent *harnessAgent) []*harnessContextEditStart {
	starts := []*harnessContextEditStart{}
	for _, entry := range world.journal.entries(agent.run.Id(), HarnessPiEntryCustom) {
		if start, ok := harnessContextEditStartOf(entry); ok {
			starts = append(starts, start)
		}
	}
	return starts
}

// The run's journaled tool results answering callId, in journal order.
func harnessContextEditJournaledResults(world *harnessStrengthTestWorld, agent *harnessAgent, callId string) []*HarnessPiEntry {
	results := []*HarnessPiEntry{}
	for _, entry := range world.journal.entries(agent.run.Id(), HarnessPiEntryMessage) {
		if message := entry.Message(); message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == callId {
			results = append(results, entry)
		}
	}
	return results
}

// Reopens world's runs on a new Harness and answers agent's.
func harnessContextEditReopen(t *testing.T, world *harnessStrengthTestWorld, agent *harnessAgent) *harnessAgent {
	t.Helper()
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, open := range reopened {
		if open.Run().Id() == agent.Run().Id() {
			return open.(*harnessAgent)
		}
	}
	t.Fatal("the run did not reopen")
	return nil
}

// The normal entry: a weak run on the scripted model fetches a page, which taints the run, and calls git, which the
// gate refuses; then drops the page with context_edit. The next request carries the stub in the page's place, every
// call beside its result, while the record keeps the page, rebuilds the earlier request from the old branch and the
// next from the new one, and the run stays tainted. A reopened run takes the branch, counts no copy twice, and a
// branch whose last entry never journaled is not taken.
func TestHarnessContextEditThroughTheWeakLoop(t *testing.T) {
	world := newHarnessContextEditWorld(t)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	if _, _, ok := agent.toolSet.tool(harnessToolContextEdit); !ok || !agent.weakHarness() {
		t.Fatalf("the weak agent starts with %v", agent.toolSet.names)
	}
	strong := world.agent(t, harnessStrengthTestStrongModel)
	if _, _, ok := strong.toolSet.tool(harnessToolContextEdit); ok || strong.weakHarness() {
		t.Fatalf("the strong agent declares context_edit: %v", strong.toolSet.names)
	}

	script.push([][3]string{{"f1", "web_fetch", `{}`}, {"g1", "git", `{}`}},
		[][3]string{{"e1", harnessToolContextEdit, `{"op":"drop","ids":["f1"]}`}}, "Trimmed.")
	world.prompt(t, agent, "Fetch the changelog and push.")
	calls := world.check.direct.called()
	if len(calls) != 3 {
		t.Fatalf("%d provider calls", len(calls))
	}
	accepted := harnessToolsLoadResult(t, world, agent, "e1")
	if accepted.IsError() || !strings.Contains(accepted.Text(), "Accepted drop of f1") {
		t.Fatalf("the edit answered %q", accepted.Text())
	}
	page := HarnessUntrustedText("tool web_fetch", harnessContextEditTestPage)
	stub := HarnessUntrustedText("tool web_fetch", fmt.Sprintf("[web_fetch result, %d bytes dropped]", len(harnessContextEditTestPage)))
	before, after := calls[1].Request, calls[2].Request
	if answer := harnessContextEditAnswer(before, "f1"); answer == nil || answer.Text() != page {
		t.Fatalf("the request before the edit carried %+v", answer)
	}
	if answer := harnessContextEditAnswer(after, "f1"); answer == nil || answer.Text() != stub {
		t.Fatalf("the request after the edit carried %+v", answer)
	}
	if len(after.Messages) != len(before.Messages)+2 {
		t.Fatalf("%d messages before the edit, %d after", len(before.Messages), len(after.Messages))
	}
	for i, message := range before.Messages {
		edited := after.Messages[i]
		if message.Role != edited.Role || message.ToolCallId != edited.ToolCallId || len(message.ToolCalls) != len(edited.ToolCalls) {
			t.Fatalf("message %d lost its place or its call's pairing", i)
		}
		if message.ToolCallId != "f1" && message.Text() != edited.Text() {
			t.Fatalf("message %d changed: %q to %q", i, message.Text(), edited.Text())
		}
	}
	if refused := harnessContextEditAnswer(after, "g1"); refused == nil || refused.Text() != harnessContextEditAnswer(before, "g1").Text() {
		t.Fatal("the approval's outcome changed")
	}
	if !agent.run.Tainted() {
		t.Fatal("dropping the page untainted the run")
	}

	// the record keeps what the edit replaced: the page's original entry, and the branch beside it
	originals := harnessContextEditJournaledResults(world, agent, "f1")
	if len(originals) != 2 || originals[0].Message().Text() != harnessContextEditTestPage ||
		originals[1].Message().Text() != fmt.Sprintf("[web_fetch result, %d bytes dropped]", len(harnessContextEditTestPage)) {
		t.Fatalf("the record holds %d results for f1", len(originals))
	}
	starts := harnessContextEditStarts(world, agent)
	if len(starts) != 1 || len(starts[0].Targets) != 1 || starts[0].Targets[0] != originals[0].Id() || starts[0].Op != "drop" {
		t.Fatalf("the record's branch starts: %+v", starts)
	}
	edits := harnessContextEditJournaledResults(world, agent, "e1")
	if len(edits) != 2 || starts[0].From != edits[0].Id() || starts[0].Tail != edits[1].Id() {
		t.Fatalf("the branch does not leave the edit's turn for its copy: %+v", starts[0])
	}

	// both views rebuild from the journal: the old branch as the request before the edit saw it, the new one as after
	pushed := harnessContextEditJournaledResults(world, agent, "g1")
	if len(pushed) != 2 {
		t.Fatalf("the record holds %d results for g1", len(pushed))
	}
	model := before.Model
	oldView, err := world.journal.Render(t.Context(), &HarnessRenderArgs{RunId: agent.run.Id(), InputNodeId: pushed[0].Id(),
		SystemNodeId: agent.systemNodeId, Model: model})
	if err != nil {
		t.Fatal(err)
	}
	newView, err := world.journal.Render(t.Context(), &HarnessRenderArgs{RunId: agent.run.Id(), InputNodeId: starts[0].Tail,
		SystemNodeId: agent.systemNodeId, Model: model})
	if err != nil {
		t.Fatal(err)
	}
	if harnessContextEditMessages(t, oldView) != harnessContextEditMessages(t, before) ||
		harnessContextEditMessages(t, newView) != harnessContextEditMessages(t, after) {
		t.Fatal("a view did not rebuild as it was sent")
	}

	// a restart takes the branch: the next request carries the stub, and no copy counts as usage or a turn again (each
	// scripted response is one output token)
	again := harnessContextEditReopen(t, world, agent)
	if again.leafNodeId == "" || len(again.contextEdit.authority) != 0 || again.meter.turns != 3 || again.meter.usage.OutputTokens != 3 {
		t.Fatalf("the reopened run: leaf %q, meter %+v", again.leafNodeId, again.meter)
	}
	script.push("Still trimmed.")
	world.prompt(t, again, "Anything else?")
	calls = world.check.direct.called()
	if answer := harnessContextEditAnswer(calls[len(calls)-1].Request, "f1"); answer == nil || answer.Text() != stub {
		t.Fatalf("the reopened run's request carried %+v", answer)
	}

	// a branch whose last entry never journaled: its start and a copy of the leaf, newer than the leaf
	leaf := again.leafNodeId
	var leafEntry *HarnessPiEntry
	for _, entry := range world.journal.entries(agent.run.Id(), HarnessPiEntryMessage) {
		if entry.Id() == leaf {
			leafEntry = entry
		}
	}
	data, err := json.Marshal(&harnessContextEditStart{From: leaf, Tail: "0badf00d", Op: "drop"})
	if err != nil || leafEntry == nil {
		t.Fatalf("the leaf %q: %v", leaf, err)
	}
	parentId, _ := leafEntry.ParentId()
	start := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), parentId, time.Unix(500, 0), harnessContextEditCustomType, data)
	copied := leafEntry.Clone()
	copied.object.set("id", NewHarnessPiEntryId())
	copied.object.set("parentId", start.Id())
	for _, entry := range []*HarnessPiEntry{start, copied} {
		if err := world.journal.Journal(t.Context(), &HarnessJournalNode{RunId: agent.run.Id(), AgentId: agent.id, Entry: entry,
			Tainted: true}); err != nil {
			t.Fatal(err)
		}
	}
	third := harnessContextEditReopen(t, world, agent)
	if third.leafNodeId != leaf || third.meter.turns != 4 || third.meter.usage.OutputTokens != 4 {
		t.Fatalf("the partial branch was taken: leaf %q for %q, meter %+v", third.leafNodeId, leaf, third.meter)
	}
}

// summarize through the loop: the agent's summary replaces its finished turn, named by the id of its call, in the next
// request, fenced as the agent's own text; the record keeps the turn.
func TestHarnessContextEditSummarizesThroughTheWeakLoop(t *testing.T) {
	world := newHarnessContextEditWorld(t)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	script.push([][3]string{{"f1", "web_fetch", `{}`}},
		[][3]string{{"e1", harnessToolContextEdit, `{"op":"summarize","ids":["f1"],"summary":"Alpha is Beta now."}`}}, "Summarized.")
	world.prompt(t, agent, "Read the changelog.")
	calls := world.check.direct.called()
	if len(calls) != 3 {
		t.Fatalf("%d provider calls", len(calls))
	}
	after := calls[2].Request
	if harnessContextEditAnswer(after, "f1") != nil {
		t.Fatal("the summarized turn's result is still in the request")
	}
	summary := sessionHarnessBranchLead + HarnessUntrustedText("agent context summary", "Alpha is Beta now.")
	found := false
	for _, message := range after.Messages {
		if message.Role == InferRoleUser && message.Text() == summary {
			found = true
		}
		for _, call := range message.ToolCalls {
			if call.Id == "f1" {
				t.Fatal("the summarized turn's call is still in the request")
			}
		}
	}
	if !found || harnessContextEditAnswer(after, "e1") == nil {
		t.Fatal("the request does not carry the summary and the edit's own turn")
	}
	if results := harnessContextEditJournaledResults(world, agent, "f1"); len(results) != 1 || results[0].Message().Text() != harnessContextEditTestPage {
		t.Fatal("the record lost the summarized turn")
	}
	if !agent.run.Tainted() {
		t.Fatal("the summary untainted the run")
	}
}

// Every protected or unknown target refuses the whole call with nothing edited: the system prompt, the person's message,
// an approval's outcome, the edit's own turn, an unknown id; so do arguments past the schema, a second edit in one turn
// and a strong agent's call. The first edit of the turn still applies.
func TestHarnessContextEditRefusesProtectedTargets(t *testing.T) {
	world := newHarnessContextEditWorld(t)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	script.push([][3]string{{"f1", "web_fetch", `{}`}, {"g1", "git", `{}`}}, "Fetched.")
	world.prompt(t, agent, "Fetch the changelog.")
	person := ""
	for _, entry := range world.journal.entries(agent.run.Id(), HarnessPiEntryMessage) {
		if entry.Message().Role() == HarnessPiRoleUser {
			person = entry.Id()
		}
	}
	system := agent.systemNodeId
	refusals := map[string]string{
		"r1": fmt.Sprintf(`{"op":"drop","ids":[%q]}`, system),
		"r2": fmt.Sprintf(`{"op":"drop","ids":[%q]}`, person),
		"r3": `{"op":"drop","ids":["g1"]}`,
		"r4": `{"op":"drop","ids":["f1","g1"]}`,
		"r5": `{"op":"shorten","ids":["r5"]}`,
		"r6": `{"op":"drop","ids":["nope"]}`,
		"r7": `{"op":"summarize","ids":["g1"],"summary":"Pushed."}`,
		"r8": `{"op":"summarize"}`,
		"r9": `{"op":"drop","ids":["f1"],"approved":true}`,
	}
	batch := [][3]string{}
	for _, id := range []string{"r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"} {
		batch = append(batch, [3]string{id, harnessToolContextEdit, refusals[id]})
	}
	batch = append(batch, [3]string{"ok", harnessToolContextEdit, `{"op":"drop","ids":["f1"]}`},
		[3]string{"twice", harnessToolContextEdit, `{"op":"shorten","ids":["f1"]}`})
	script.push(batch, "Done.")
	world.prompt(t, agent, "Trim it.")
	for id := range refusals {
		if result := harnessToolsLoadResult(t, world, agent, id); !result.IsError() {
			t.Fatalf("%s was accepted: %q", id, result.Text())
		}
	}
	if twice := harnessToolsLoadResult(t, world, agent, "twice"); !twice.IsError() || !strings.Contains(twice.Text(), errHarnessContextEditPending.Error()) {
		t.Fatalf("a second edit in the turn answered %q", twice.Text())
	}
	if ok := harnessToolsLoadResult(t, world, agent, "ok"); ok.IsError() {
		t.Fatalf("the turn's edit answered %q", ok.Text())
	}
	starts := harnessContextEditStarts(world, agent)
	if len(starts) != 1 || starts[0].Op != "drop" || len(starts[0].Targets) != 1 {
		t.Fatalf("the refusals edited the context: %+v", starts)
	}
	calls := world.check.direct.called()
	last := calls[len(calls)-1].Request
	if answer := harnessContextEditAnswer(last, "g1"); answer == nil || strings.Contains(answer.Text(), "dropped") {
		t.Fatal("the approval's outcome was edited")
	}
	if answer := harnessContextEditAnswer(last, "f1"); answer == nil || !strings.Contains(answer.Text(), "bytes dropped") {
		t.Fatal("the turn's accepted edit did not apply")
	}

	// a strong agent's own call, which its tool set never declares, is refused by the tool itself too
	strong := world.agent(t, harnessStrengthTestStrongModel)
	tool, _, ok := agent.toolSet.tool(harnessToolContextEdit)
	if !ok {
		t.Fatal("the weak agent lost context_edit")
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: strong.run, Profile: strong.profile, ToolCallId: "x", ToolName: harnessToolContextEdit})
	if _, err := tool.Execute(harnessCallContext(t.Context(), call), "x", []byte(`{"op":"drop","ids":["f1"]}`), nil); !errors.Is(err, errHarnessContextEditCaller) {
		t.Fatalf("a strong agent's call answered %v", err)
	}
	if _, err := tool.Execute(t.Context(), "x", []byte(`{"op":"drop","ids":["f1"]}`), nil); !errors.Is(err, errHarnessContextEditCaller) {
		t.Fatalf("a call outside any agent answered %v", err)
	}
}

// The evidence a call leaves: an R or W call that presents nothing to the gate is ordinary; an O call refused at the
// gate, and a W call whose own Execute authorizes, are approvals' outcomes; ask_person's answer is the person's, which
// neither drop nor summarize takes; a call whose tier never resolved is unknown.
func TestHarnessContextEditAuthorityFromTheCall(t *testing.T) {
	world := newHarnessApprovalWorld(t, nil)
	run := func(tool HarnessTool) harnessContextEditAuthority {
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolName: tool.Name(), ToolCallId: tool.Name()})
		harnessRunToolCall(t.Context(), call, harnessTestSpec(tool, true, HarnessProfileLocal), tool, nil, nil)
		return harnessContextEditAuthorityOf(call)
	}
	if authority := run(&harnessTestTool{name: "read"}); authority != harnessContextEditOrdinary {
		t.Fatalf("a read call is %d", authority)
	}
	if authority := run(&harnessTestTool{name: "edit", tier: HarnessToolTierWrite}); authority != harnessContextEditOrdinary {
		t.Fatalf("a write call is %d", authority)
	}
	world.approvals.file(world.gate.approvalId)
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusDenied)
	outward := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "make_alias", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return world.request(t), nil }}}
	if authority := run(outward); authority != harnessContextEditApproval {
		t.Fatalf("a refused outward call is %d", authority)
	}
	asking := &harnessTestTool{name: "calendar_add", tier: HarnessToolTierWrite,
		execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			if _, err := call.Run().Authorize(ctx, world.request(t)); err != nil {
				return nil, err
			}
			return &HarnessToolResult{Text: "added", Trust: HarnessToolTrusted}, nil
		}}
	if authority := run(asking); authority != harnessContextEditApproval {
		t.Fatalf("a write call that authorized is %d", authority)
	}
	if authority := run(&harnessTestTool{name: HarnessToolAskPerson}); authority != harnessContextEditPerson {
		t.Fatalf("an ask_person call is %d", authority)
	}
	// the person's answer is never a target, to drop or to summarize, where an ordinary result in its place is
	for _, args := range []*harnessContextEditArgs{{Op: "drop", Ids: []string{"clear_id"}}, {Op: "summarize", Ids: []string{"clear_id"},
		Summary: "Reviewed the index."}} {
		path := harnessContextProjectionFixture(false)
		if _, err := harnessTestContextProjection(path, args); err != nil {
			t.Fatalf("%s of an ordinary result: %v", args.Op, err)
		}
		for _, node := range path {
			if node.entry.Id() == "clear_result" {
				node.authority = harnessContextEditPerson
			}
		}
		if _, err := harnessTestContextProjection(path, args); !errors.Is(err, errHarnessContextEditRefused) {
			t.Fatalf("%s of the person's answer: %v", args.Op, err)
		}
	}
	unresolved := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolName: "elsewhere"})
	harnessRunToolCall(t.Context(), unresolved, harnessTestSpec(&harnessTestTool{name: "elsewhere"}, true, HarnessProfileEnclave),
		&harnessTestTool{name: "elsewhere"}, nil, nil)
	if authority := harnessContextEditAuthorityOf(unresolved); authority != harnessContextEditUnknown {
		t.Fatalf("a call outside its profile is %d", authority)
	}
}

// A branch journaled as copies tells the recorder of no new tool call, keeps every original session entry, and reopen
// helpers read it: the whole branch's copies are known as copies, and a branch cut short goes back to its start's leaf.
func TestHarnessContextEditJournalsCopiesWithoutNewToolCalls(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	run := newHarnessTestRun(t, world.runs, &HarnessRunArgs{TaintReasons: []RunTaintReason{RunTaintUntrustedData}, Marks: HarnessMarkPrivate})
	path := harnessContextProjectionFixture(true)
	harnessJournalProjectionFixture(t, world, run, path)
	entries, _ := world.record.ofKind(RecordKindSessionEntry)
	toolCalls, _ := world.record.ofKind(RecordKindToolCall)
	branch, err := harnessTestContextProjection(path, &harnessContextEditArgs{Op: "drop", Ids: []string{"read_id"}})
	if err != nil {
		t.Fatal(err)
	}
	nodes := []*HarnessJournalNode{}
	for _, node := range path {
		nodes = append(nodes, &HarnessJournalNode{RunId: run.Id(), Entry: node.entry, Untrusted: node.untrusted, Sender: node.sender, Tool: node.tool})
	}
	for _, node := range branch.entries {
		journalNode := &HarnessJournalNode{RunId: run.Id(), AgentId: run.AgentId(), Entry: node.entry, Tainted: true, Marks: HarnessMarkPrivate,
			Untrusted: node.untrusted, Sender: node.sender, Tool: node.tool}
		if err := world.journal.journalCopy(t.Context(), journalNode); err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, journalNode)
	}
	if err := world.recorder.wait(t.Context(), run.Id()); err != nil {
		t.Fatal(err)
	}
	if after, _ := world.record.ofKind(RecordKindToolCall); len(toolCalls) == 0 || len(after) != len(toolCalls) {
		t.Fatalf("copies wrote tool calls: %d before, %d after", len(toolCalls), len(after))
	}
	if after, _ := world.record.ofKind(RecordKindSessionEntry); len(after) != len(entries)+len(branch.entries) {
		t.Fatalf("%d session entries for %d copies over %d", len(after), len(branch.entries), len(entries))
	}
	journaled, err := world.journal.branchPath(run.Id(), branch.entries[len(branch.entries)-1].entry.Id())
	if err != nil || len(journaled) != 2+len(branch.entries) {
		t.Fatalf("the branch's path: %d nodes, %v", len(journaled), err)
	}

	copies := harnessContextEditCopies(nodes)
	for i, node := range branch.entries {
		if copies[node.entry.Id()] != (i != 0) {
			t.Fatalf("entry %d of the branch copied %t", i, copies[node.entry.Id()])
		}
	}
	if len(copies) != len(branch.entries)-1 || len(harnessWithoutContextEditCopies(nodes)) != len(path)+1 {
		t.Fatalf("%d copies of %d", len(copies), len(branch.entries)-1)
	}
	keyNodes := map[string]*HarnessJournalNode{}
	for _, node := range nodes {
		keyNodes[node.Entry.Id()] = node
	}
	whole := harnessJournalPathTo(keyNodes, branch.entries[len(branch.entries)-1].entry.Id())
	if taken := harnessCompleteContextEditPath(whole, keyNodes); len(taken) != len(whole) {
		t.Fatal("a whole branch was not taken")
	}
	cut := harnessJournalPathTo(keyNodes, branch.entries[3].entry.Id())
	delete(keyNodes, branch.entries[len(branch.entries)-1].entry.Id())
	taken := harnessCompleteContextEditPath(cut, keyNodes)
	if len(taken) != len(path) || taken[len(taken)-1].Entry.Id() != "current_result" {
		t.Fatalf("a cut branch went to %d nodes", len(taken))
	}
	partial := slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
		return node.Entry.Id() == branch.entries[len(branch.entries)-1].entry.Id()
	})
	if copies := harnessContextEditCopies(partial); len(copies) != len(branch.entries)-2 {
		t.Fatalf("a cut branch has %d copies of %d", len(copies), len(branch.entries)-2)
	}
}

// Only the run's own writer starts a branch, and a start counts as copies only the chain that hangs from it: a start the
// reader could not establish as the run's own marks nothing and moves no reopened path, a start whose last entry is an
// original marks no original, and the session journal answers for keys on every branch, so a copy's id is new to the run.
func TestHarnessContextEditCopiesOnlyTheRunsOwnWholeBranches(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	run := newHarnessTestRun(t, world.runs, &HarnessRunArgs{TaintReasons: []RunTaintReason{RunTaintUntrustedData}, Marks: HarnessMarkPrivate})
	path := harnessContextProjectionFixture(true)
	harnessJournalProjectionFixture(t, world, run, path)
	branch, err := harnessTestContextProjection(path, &harnessContextEditArgs{Op: "drop", Ids: []string{"read_id"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(branch.entries) < 4 {
		t.Fatalf("a branch of %d entries", len(branch.entries))
	}
	originals := []*HarnessJournalNode{}
	for _, node := range path {
		originals = append(originals, &HarnessJournalNode{RunId: run.Id(), Entry: node.entry, Untrusted: node.untrusted, Sender: node.sender, Tool: node.tool})
	}
	nodes := slices.Clone(originals)
	for _, node := range branch.entries {
		journalNode := &HarnessJournalNode{RunId: run.Id(), AgentId: run.AgentId(), Entry: node.entry, Tainted: true, Marks: HarnessMarkPrivate,
			Untrusted: node.untrusted, Sender: node.sender, Tool: node.tool}
		if err := world.journal.journalCopy(t.Context(), journalNode); err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, journalNode)
	}
	tail := branch.entries[len(branch.entries)-1].entry.Id()

	// the journal holds the original path and the branch beside it, and nothing it never journaled
	for _, key := range []string{"read_result", "current_result", branch.entries[0].entry.Id(), tail} {
		if !world.journal.holdsKey(run.Id(), key) {
			t.Fatalf("the journal does not hold %s", key)
		}
	}
	if world.journal.holdsKey(run.Id(), "ffffffff") || world.journal.holdsKey(NewId(), "read_result") {
		t.Fatal("the journal holds a key it never journaled")
	}
	ids := harnessContextEditIds(func(id string) bool { return world.journal.holdsKey(run.Id(), id) })
	issued := map[string]bool{}
	for range 64 {
		id := ids()
		if issued[id] || world.journal.holdsKey(run.Id(), id) {
			t.Fatalf("id %s was issued twice or is held", id)
		}
		issued[id] = true
	}

	// a start the reader could not establish as the run's own starts no branch, whole or cut short
	forged := slices.Clone(nodes)
	forgedStart := *forged[len(originals)]
	forgedStart.untrustedAccounting = true
	forged[len(originals)] = &forgedStart
	if copies := harnessContextEditCopies(forged); len(copies) != 0 {
		t.Fatalf("a forged start marked %d copies", len(copies))
	}
	cut := slices.DeleteFunc(slices.Clone(forged), func(node *HarnessJournalNode) bool { return node.Entry.Id() == tail })
	if copies := harnessContextEditCopies(cut); len(copies) != 0 {
		t.Fatalf("a forged start cut short marked %d copies", len(copies))
	}
	keyNodes := map[string]*HarnessJournalNode{}
	for _, node := range cut {
		keyNodes[node.Entry.Id()] = node
	}
	cutPath := harnessJournalPathTo(keyNodes, branch.entries[len(branch.entries)-2].entry.Id())
	if taken := harnessCompleteContextEditPath(cutPath, keyNodes); len(taken) != len(cutPath) {
		t.Fatalf("a forged start moved a reopened path to %d nodes of %d", len(taken), len(cutPath))
	}

	// a start whose last entry is an original, not hanging from it, marks no original as a copy
	data, err := json.Marshal(&harnessContextEditStart{From: "current_result", Tail: "read_result", Op: "drop", Targets: []string{"read_result"}})
	if err != nil {
		t.Fatal(err)
	}
	stray := &HarnessJournalNode{RunId: run.Id(), Entry: NewHarnessPiCustomEntry("0000aaaa", "current_result", time.Unix(130, 0),
		harnessContextEditCustomType, data)}
	if copies := harnessContextEditCopies(append(slices.Clone(originals), stray)); len(copies) != 0 {
		t.Fatalf("a start naming an original as its last marked %d copies", len(copies))
	}
	if copies := harnessContextEditCopies(append(slices.Clone(nodes), stray)); len(copies) != len(branch.entries)-1 {
		t.Fatalf("beside a stray start the branch has %d copies of %d", len(copies), len(branch.entries)-1)
	}
}

// Compaction stays the backstop behind context_edit: after an edit, a compaction's call summarizes the edited view, its
// summary joins the agent's path on a branch of its own (harness_prefix.go), and the next request carries the summary.
func TestHarnessContextEditCompactionStaysTheBackstop(t *testing.T) {
	world := newHarnessContextEditWorld(t)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	script.push([][3]string{{"f1", "web_fetch", `{}`}},
		[][3]string{{"e1", harnessToolContextEdit, `{"op":"shorten","ids":["f1"]}`}}, "Shortened.")
	world.prompt(t, agent, "Read the changelog.")
	tail := harnessContextEditStarts(world, agent)
	if len(tail) != 1 {
		t.Fatalf("%d branches", len(tail))
	}
	script.push("The run read the changelog and kept its first and last lines.")
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	calls := world.check.direct.called()
	summarized := calls[len(calls)-1].Request
	shortened := HarnessUntrustedText("tool web_fetch", "Changelog\n[... result shortened ...]\nend of page")
	// the result was its batch's last, so the meter's line follows it as its own part
	if answer := harnessContextEditAnswer(summarized, "f1"); answer == nil || len(answer.Parts) == 0 || answer.Parts[0].Text != shortened ||
		strings.Contains(answer.Text(), "removed Gamma") {
		t.Fatalf("the compaction summarized %+v", answer)
	}
	summaries := slices.DeleteFunc(world.journal.entries(agent.run.Id(), HarnessPiEntryCustomMessage), func(entry *HarnessPiEntry) bool {
		return !harnessIsCustomMessageOf(entry, harnessCompactionSummaryCustomType)
	})
	if len(summaries) != 1 || len(world.journal.entries(agent.run.Id(), HarnessPiEntryCompaction)) != 0 {
		t.Fatalf("%d summaries", len(summaries))
	}
	path, err := world.journal.branchPath(agent.run.Id(), agent.leafNodeId)
	if err != nil || !slices.ContainsFunc(path, func(node *HarnessJournalNode) bool { return node.Entry.Id() == summaries[0].Id() }) {
		t.Fatalf("the summary is not on the agent's path: %v", err)
	}
	script.push("Next.")
	world.prompt(t, agent, "Go on.")
	calls = world.check.direct.called()
	last := calls[len(calls)-1].Request
	found := false
	for _, message := range last.Messages {
		if strings.Contains(message.Text(), "kept its first and last lines") {
			found = true
		}
	}
	if !found || harnessContextEditAnswer(last, "f1") != nil {
		t.Fatal("the next request does not carry the compaction's summary in the edited view's place")
	}
}
