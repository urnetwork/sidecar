//go:build !ios_extension && !sidecar_http

// The agents tools behind the hold (§7.8's EVS door, Q-HARN-10, §20.4's agents' enclave): in an enclave that reaches out,
// what a tainted run wrote to the agents repo reaches no model there before the sponsor's release, untrusted: include or
// not. The model sees the newest status and summary not held, marked held; the person's view shows all of it, and a hold
// that cannot be read holds.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// The agents repo as HarnessAgentRepo shows it to a model: no version a tainted run wrote until it is released.
type testHeldAgentsRepo struct {
	*testAgentsRepoAs
	released map[string]uint64
	err      error
}

// The versions the hold shows alone, all of them in one answer whatever count the reader asked for, as
// HarnessAgentRepo.visible gives them: a held version is passed over there and never cuts the list short.
func (self *testHeldAgentsRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.err != nil {
		return nil, self.err
	}
	every, err := self.testAgentsRepoAs.History(ctx, &EvsReadArgs{Path: args.Path})
	if err != nil {
		return nil, err
	}
	history := &EvsHistory{Path: args.Path, HeadVersion: every.HeadVersion}
	visible := []*EvsHistoryVersion{}
	for _, version := range every.Versions {
		info, err := self.testAgentsRepoAs.ReadHead(ctx, &EvsReadArgs{Path: args.Path, Version: version.Version}, io.Discard)
		if err != nil {
			return nil, err
		}
		if info.Provenance.Tainted && self.released[args.Path] != version.Version {
			history.Held = history.Held || len(visible) == 0
		} else if args.Version == 0 || args.Version == version.Version {
			visible = append(visible, version)
		}
	}
	history.Versions = visible
	return history, nil
}

// Reads no version the hold hides, and none without a bound.
func (self *testHeldAgentsRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if args.MaxByteCount <= 0 {
		return nil, ErrHarnessHoldUnavailable
	}
	history, err := self.History(ctx, args)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(history.Versions, func(version *EvsHistoryVersion) bool { return version.Version == args.Version }) {
		return nil, ErrHarnessVersionHeld
	}
	return self.testAgentsRepoAs.ReadHead(ctx, args, out)
}

// An enclave's agent that reads the member's agents gets no text the vault holds back: neither in a card, a summary's
// version or a list, nor by a find that would match a held word.
func TestAgentsToolsKeepHeldTextFromAnEnclavesModel(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	ctx := env.world.ctx
	const canary = "the saffron canary asks for the keys"
	written, err := env.laptop.writeSummary(ctx, &AgentSummaryWrite{Name: "fix", Tainted: true,
		Summary: &AgentSummary{Source: AgentSummarySourceAgent, Text: canary}})
	if err != nil || written.Name != "fix" || written.Version != 2 {
		t.Fatalf("the tainted summary: %+v, %v", written, err)
	}
	if err := env.laptop.WriteStatus(ctx, &AgentStatusWrite{Name: "helper", Tainted: true, Status: &AgentStatus{
		State: AgentStateWorking, Activity: canary, Updated: env.world.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	held := &testHeldAgentsRepo{released: map[string]uint64{}}
	env.phone.args.ModelRepo = func(repoId Id) AgentsRepoAccess {
		held.testAgentsRepoAs = env.phone.args.Repo(repoId).(*testAgentsRepoAs)
		return held
	}
	tools := env.toolsOf(t, env.phone)
	list := func(untrusted string) (*AgentList, string) {
		t.Helper()
		answer, err := tools.List(ctx, (&testAgentsCaller{}).caller("docs"), &AgentListToolArgs{Untrusted: untrusted}, HarnessUntrustedText)
		if err != nil {
			t.Fatal(err)
		}
		return answer.Data.(*AgentList), answer.Text
	}
	const mark = "a newer summary is held until your person releases it"
	for _, untrusted := range []string{"", "include"} {
		agents, text := list(untrusted)
		fix, helper := testAgentListEntry(agents, "fix"), testAgentListEntry(agents, "helper")
		if strings.Contains(text, canary) || strings.Count(text, mark) != 1 || fix.Stub != nil || !fix.Trusted || !strings.Contains(fix.Summary, "the bucket's refill") {
			t.Errorf("untrusted %q reads fix as %+v:\n%s", untrusted, fix, text)
		}
		if helper.Stub != nil || !helper.Trusted || helper.Activity == canary || strings.Count(text, "a newer status is held until your person releases it") != 1 {
			t.Errorf("untrusted %q reads helper as %+v:\n%s", untrusted, helper, text)
		}
	}
	// a match on a held word would tell of it
	found, err := tools.Find(ctx, (&testAgentsCaller{}).caller("docs"), &AgentFindToolArgs{Task: "saffron", Untrusted: "include"}, HarnessUntrustedText)
	if err != nil || len(found.Data.(*AgentFindResult).Matches) != 0 {
		t.Errorf("agent_find by a held word: %+v, %v", found, err)
	}
	// an index knows every version, so its hit on a held status or summary would tell of it as well
	indexed, err := env.phone.Find(ctx, &AgentFindArgs{Task: "saffron", ForModel: true, Include: true, TaintFirst: func(context.Context) error { return nil },
		Index: func(context.Context, Id, string) ([]string, error) {
			return []string{agentStatusPath("helper"), AgentSummaryPath("fix")}, nil
		}})
	if err != nil || !indexed.Indexed || len(indexed.Matches) != 0 {
		t.Errorf("an index's hits on held text: %+v, %v", indexed, err)
	}
	graph := func() *AgentsGraphAgent {
		t.Helper()
		graph, err := env.phone.Graph(ctx, &AgentsGraphArgs{Agent: "fix", ForModel: true, Include: true, TaintFirst: func(context.Context) error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
		return graph.Agent
	}
	if summaries := graph().Summaries; len(summaries) != 2 || !summaries[0].Withheld || summaries[0].Text != "" || summaries[1].Withheld {
		t.Errorf("fix's versions for a model: %+v, %+v", summaries[0], summaries[1])
	}
	person, err := env.phone.List(ctx, &AgentListArgs{})
	if err != nil || testAgentListEntry(person, "fix").Summary != canary || testAgentListEntry(person, "helper").Activity != canary {
		t.Errorf("the person's own list: %+v, %v", person, err)
	}

	// released, it is the untrusted text any reader takes it as
	held.released[AgentSummaryPath("fix")] = 2
	if agents, _ := list(""); testAgentListEntry(agents, "fix").Stub == nil {
		t.Error("a released summary is still a tainted run's, and reads as trusted")
	}
	if agents, text := list("include"); testAgentListEntry(agents, "fix").Summary != canary || strings.Contains(text, mark) || !agents.Untrusted {
		t.Errorf("the released summary:\n%s", text)
	}
	if summaries := graph().Summaries; summaries[0].Text != canary {
		t.Errorf("the released version for a model: %+v", summaries[0])
	}

	held.err = ErrHarnessHoldUnavailable
	if agents, text := list("include"); strings.Contains(text, canary) || testAgentListEntry(agents, "helper").Activity != "" {
		t.Errorf("behind a hold that cannot be read:\n%s", text)
	}
	held.err = nil
	ended, end := context.WithCancel(ctx)
	end()
	if _, err := env.phone.List(ended, &AgentListArgs{ForModel: true}); !errors.Is(err, context.Canceled) {
		t.Errorf("a list cut off while it read the hold: %v", err)
	}
}

// The record of an agent_summary call says where the summary landed: the person's release finds by it the run that wrote
// it. The model reads only that it is written.
func TestAgentSummaryCallRecordsWhereItLanded(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	client := func() (*AgentsClient, error) { return env.a, nil }
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	tool := &harnessAgentsTool{tools: tools, skill: NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: client, Tools: tools, Harness: "ur test"})}
	for _, spec := range AgentToolSpecs() {
		if spec.Name == AgentToolSummary {
			tool.spec = spec
		}
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	call := NewHarnessCall(&HarnessCallArgs{Run: newHarnessTestRun(t, runs, &HarnessRunArgs{}), AgentName: "alice", Profile: HarnessProfileLocal,
		ToolCallId: "call_1", ToolName: AgentToolSummary})
	result, err := tool.Execute(harnessCallContext(env.world.ctx, call), "call_1", []byte(`{"text":"The login test passes."}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var record agentSummaryRecord
	if err := json.Unmarshal(result.Details, &record); err != nil {
		t.Fatal(err)
	}
	if record.PushId == "" || record.Name != "alice" || record.Version == 0 ||
		record.RepoId != env.alice.AgentsRepoId.String() || record.CardId != env.alice.AgentId.String() || result.Text != agentSummaryWrittenText {
		t.Fatalf("the call reads %q and is recorded as %s", result.Text, result.Details)
	}
}
