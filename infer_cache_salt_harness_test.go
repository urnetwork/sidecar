//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The Harness's side of the cache salt (QD-1653): where a run records its salt, and when the salt stays the same.

import (
	"context"
	"strings"
	"testing"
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

// Two runs of one member record different salts. Each records its own as the first line of its system message, and
// every call of the run, a compaction's among them, sends that line.
func TestHarnessRunRecordsItsOwnSalt(t *testing.T) {
	// a 32k window, which the first prompt's 25,000 tokens pass, so the second prompt compacts first
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("one"), harnessTextCall("the summary"), harnessTextCall("two"), harnessTextCall("three"))
	first := world.agent(t, &HarnessAgentSpec{Name: "first", Instructions: "Be brief."})
	testHarnessSaltPrompt(t, first, strings.Repeat("a", 100000))
	testHarnessSaltPrompt(t, first, "a short question")
	second := world.agent(t, &HarnessAgentSpec{Name: "second", Instructions: "Be brief."})
	testHarnessSaltPrompt(t, second, "a short question")

	requests := router.made()
	if len(requests) != 4 || !strings.HasPrefix(requests[1].Messages[len(requests[1].Messages)-1].Text(), "Summarize the conversation") {
		t.Fatalf("%d requests, or the second is no compaction's", len(requests))
	}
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
		if line, ok := harnessSystemCacheSaltLine(node.Entry.Message()); !ok || line != c.line {
			t.Errorf("a run's system message records %q, its calls send %q", line, c.line)
		}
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
