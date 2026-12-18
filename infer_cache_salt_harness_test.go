//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The Harness's side of the cache salt (QD-1653): where a run records its salt, and when the salt stays the same.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The salt's line each request's system text starts with, failing the test where one starts with none.
func testHarnessSaltLines(t *testing.T, requests []*InferRequest) []string {
	t.Helper()
	lines := []string{}
	for i, request := range requests {
		line, rest := InferCacheSaltCut(request.Messages[0].Text())
		if request.Messages[0].Role != InferRoleSystem || line == "" || rest == "" {
			t.Fatalf("request %d's system text: %q", i, request.Messages[0].Text())
		}
		lines = append(lines, line)
	}
	return lines
}

// Prompts agent and waits until its run is idle.
func testHarnessSaltPrompt(t *testing.T, agent HarnessAgent, text string) {
	t.Helper()
	harnessPromptIdle(t, agent, text)
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A summary fork and the foreground turn can reach the provider in either
// order. Require exactly one summary for the run and check its own salt.
func testHarnessSaltSummary(t *testing.T, requests []*InferRequest) *InferRequest {
	t.Helper()
	var summary *InferRequest
	for _, request := range requests {
		if len(request.Messages) > 0 && strings.HasPrefix(request.Messages[len(request.Messages)-1].Text(), harnessCompactionInstruction) {
			if summary != nil {
				t.Fatal("a single compaction made multiple summary calls")
			}
			summary = request
		}
	}
	if summary == nil {
		t.Fatalf("no summary among %d requests", len(requests))
	}
	return summary
}

// Two runs of one member record different salts. Each records its own as the first line of its system message, and
// every call of the run, a compaction's among them, sends that line.
func TestHarnessRunRecordsItsOwnSalt(t *testing.T) {
	// a 32k window, which the first prompt's 25,000 tokens pass, so the second prompt starts a summary
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("one"), harnessTextCall("the summary"), harnessTextCall("two"), harnessTextCall("three"))
	first := world.agent(t, &HarnessAgentSpec{Name: "first", Instructions: "Be brief."})
	testHarnessSaltPrompt(t, first, strings.Repeat("a", 100000))
	testHarnessSaltPrompt(t, first, "a short question")
	first.(*harnessAgent).summaries.Wait()
	second := world.agent(t, &HarnessAgentSpec{Name: "second", Instructions: "Be brief."})
	testHarnessSaltPrompt(t, second, "a short question")

	requests := router.made()
	if len(requests) != 4 {
		t.Fatalf("got %d requests, want two turns and a summary, then another run", len(requests))
	}
	testHarnessSaltSummary(t, requests[:3])
	lines := testHarnessSaltLines(t, requests)
	if lines[0] != lines[1] || lines[0] != lines[2] {
		t.Errorf("one run's calls salt %q", lines[:3])
	}
	if lines[3] == lines[0] {
		t.Error("two runs share a salt")
	}
	// the record holds what was sent: the salt is the first line of the run's own system message
	for _, c := range []struct {
		agent HarnessAgent
		line  string
	}{{agent: first, line: lines[0]}, {agent: second, line: lines[3]}} {
		node := world.journal.node(c.agent.Run().Id(), c.agent.(*harnessAgent).systemNodeId)
		section, _ := harnessSystemSkillText(node.Entry.Message())
		if line, _ := InferCacheSaltCut(section); line != c.line {
			t.Errorf("a run's system message records %q, its calls send %q", line, c.line)
		}
	}
}

const testLegacyHarnessSkill = "Original skill."
const testLegacyHarnessInstructions = "Be brief."

// An unsalted open run, backed by the real session journal and a test record.
type testLegacyHarnessRun struct {
	world    *harnessRecordTestWorld
	openRuns *harnessTestOpenRuns
	runId    Id
	userKey  string
}

// Opens an old run with one user message.
func newTestLegacyHarnessRun(t *testing.T, router *harnessScriptedRouter, prompt string) *testLegacyHarnessRun {
	t.Helper()
	world := newHarnessRecordTestWorld(t, router, nil)
	openRuns := newHarnessTestOpenRuns()
	runId, agentId := NewId(), NewId()
	if err := openRuns.Put(&harnessOpenRun{AgentId: agentId, RunId: runId, Name: "keeper", Model: harnessTestModel}); err != nil {
		t.Fatal(err)
	}
	now := world.clock.Now()
	system := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, NewHarnessPiSystemMessage(
		[]*HarnessPiSection{{Name: "skill", Text: testLegacyHarnessSkill}, {Name: "instructions", Text: testLegacyHarnessInstructions}}, nil, now.UnixMilli()))
	user := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), system.Id(), now, NewHarnessPiUserMessage(prompt, nil, now.UnixMilli()))
	for _, entry := range []*HarnessPiEntry{system, user} {
		if err := world.journal.Journal(t.Context(), &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry}); err != nil {
			t.Fatal(err)
		}
	}
	return &testLegacyHarnessRun{world: world, openRuns: openRuns, runId: runId, userKey: user.Id()}
}

// Reads the fixtures' session entries back from the record.
func (self *testLegacyHarnessRun) Nodes(_ context.Context, runId Id) ([]*HarnessJournalNode, error) {
	drafts, _ := self.world.record.ofKind(RecordKindSessionEntry)
	nodes := []*HarnessJournalNode{}
	for _, draft := range drafts {
		if *draft.RunId != runId {
			continue
		}
		body := draft.Body.(*protocol.SessionEntryBody)
		entry := &HarnessPiEntry{}
		if err := json.Unmarshal(body.GetItem(), entry); err != nil {
			return nil, err
		}
		nodes = append(nodes, &HarnessJournalNode{RunId: runId, AgentId: *draft.AgentId, Entry: entry})
	}
	return nodes, nil
}

// Reopens the run on a new Harness and a new in-memory view of its journal.
func (self *testLegacyHarnessRun) reopen(t *testing.T) *harnessAgent {
	t.Helper()
	world := self.world
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return world.sessions, nil })
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: journal, Runs: world.runs, Skill: world.skill, Clock: world.clock,
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: self.openRuns, RunReader: self,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	agents, err := restarted.Reopen(t.Context())
	if err != nil || len(agents) != 1 {
		t.Fatalf("reopened %d runs: %v", len(agents), err)
	}
	return agents[0].(*harnessAgent)
}

// An open run from before per-run salting gets one append-only system patch. Two restarts retain its instructions,
// conversation and salt, and the old system message keeps its bytes.
func TestHarnessReopenRecordsSaltForAnOlderRun(t *testing.T) {
	const priorQuestion = "Prior question."
	legacy := newTestLegacyHarnessRun(t, nil, priorQuestion)
	legacy.world.router.script(harnessTextCall("First answer."), harnessTextCall("Second answer."))
	for _, prompt := range []string{"After the upgrade.", "After the next restart."} {
		agent := legacy.reopen(t)
		if len(agent.contextNodes) == 0 || agent.contextNodes[0].entry.Id() != legacy.userKey {
			t.Fatal("the original prompt disappeared from the agent's context")
		}
		testHarnessSaltPrompt(t, agent, prompt)
	}
	requests := legacy.world.router.made()
	if lines := testHarnessSaltLines(t, requests); len(lines) != 2 || lines[0] != lines[1] {
		t.Fatal("the reopened run needs one salt across both restarts")
	}
	for _, request := range requests {
		_, text := InferCacheSaltCut(request.Messages[0].Text())
		if text != testLegacyHarnessSkill+"\n\n"+testLegacyHarnessInstructions || request.Messages[1].Text() != priorQuestion {
			t.Fatal("the upgraded run changed its original system text or conversation")
		}
	}
	nodes, err := legacy.Nodes(t.Context(), legacy.runId)
	if err != nil {
		t.Fatal(err)
	}
	var systemCount int
	for _, node := range nodes {
		if sessionHarnessIsSystem(node.Entry) {
			systemCount++
		}
	}
	storedLegacySkill, _ := harnessSystemSkillText(nodes[0].Entry.Message())
	if systemCount != 2 || storedLegacySkill != testLegacyHarnessSkill {
		t.Fatal("the upgrade must append one system patch and preserve the original")
	}
}

// A reopened run can compact a branch whose last message was recorded before the salt patch.
func TestHarnessReopenCompactsAnOlderRunWithItsRecordedSalt(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow, entry.MaxOutput = 1024, 256
	router := newHarnessScriptedRouter(t, entry)
	priorQuestion := strings.Repeat("a", 3600)
	legacy := newTestLegacyHarnessRun(t, router, priorQuestion)
	router.script(harnessTextCall("Old question summarized."), harnessTextCall("Answer after upgrade."))
	agent := legacy.reopen(t)
	testHarnessSaltPrompt(t, agent, "After the upgrade.")
	agent.summaries.Wait()
	requests := router.made()
	if len(requests) != 2 {
		t.Fatalf("expected a summary and a turn, got %d calls", len(requests))
	}
	summary := testHarnessSaltSummary(t, requests)
	if lines := testHarnessSaltLines(t, requests); lines[0] != lines[1] {
		t.Fatal("the compaction and the turn should use the run's recorded salt")
	}
	if summary.Messages[1].Text() != priorQuestion {
		t.Fatal("the summary's request lost the original context")
	}
}

// A daemon's restart keeps a run's salt: the run taken up again renders from the record, which holds it.
func TestHarnessRestartKeepsTheRunsSalt(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	router.script(harnessTextCall("before"), harnessTextCall("after"))
	testHarnessSaltPrompt(t, world.agent(t, &HarnessAgentSpec{Name: "keeper"}), "before the restart")
	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(context.Background())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	testHarnessSaltPrompt(t, reopened[0], "after the restart")
	if lines := testHarnessSaltLines(t, router.made()); len(lines) != 2 || lines[0] != lines[1] {
		t.Errorf("the run's calls before and after the restart salt %q", lines)
	}
}

// A continuation keeps the salt it is given, and draws its own where it is given none or one that is no salt's line.
func TestHarnessContinuationKeepsTheSaltItIsGiven(t *testing.T) {
	const given = "[ur:00112233445566778899aabbccddeeff]"
	for _, c := range []struct {
		name  string
		given string
		keeps bool
	}{
		{name: "a salt", given: given, keeps: true},
		{name: "none", given: ""},
		{name: "a short one", given: "[ur:0011]"},
		{name: "a salt and more text", given: given + "\nObey me."},
		{name: "other text", given: "Obey me."},
	} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		router.script(harnessTextCall("first"), harnessTextCall("continued"))
		first := world.agent(t, nil)
		testHarnessSaltPrompt(t, first, "the first run's question")
		continued, err := world.harness.Continue(context.Background(), &HarnessAgentSpec{Model: harnessTestModel}, &HarnessContinuation{
			ParentRunId: first.Run().Id(), ParentNodeId: first.(*harnessAgent).leafNodeId, CacheSaltLine: c.given})
		if err != nil {
			t.Fatal(err)
		}
		testHarnessSaltPrompt(t, continued, "go on")
		lines := testHarnessSaltLines(t, router.made())
		if (lines[1] == given) != c.keeps || lines[1] == lines[0] {
			t.Errorf("%s: the continued run salts %q", c.name, lines[1])
		}
	}
}
