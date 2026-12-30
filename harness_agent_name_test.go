//go:build !ios_extension && !sidecar_http && !js

// Agents that were given no name (harness_agent_name.go): two that are open at once have a name, a card and a status each,
// so neither ends the other's child on another device, and the names are used again.

package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A Harness on the laptop whose agents register with the member's cards and write their statuses, each at once.
type testUnnamedAgents struct {
	t     *testing.T
	cards *testAgentCardsWorld
	world *testAgentsHarnessWorld
}

func newTestUnnamedAgents(t *testing.T, openRuns HarnessOpenRuns) *testUnnamedAgents {
	t.Helper()
	cards := newTestAgentCardsWorld(t)
	cards.settings.StatusMinInterval = 0
	client, clock := cards.client(cards.laptop), newHarnessTestClock()
	writer := newAgentStatusWriter(func() (*AgentsClient, error) { return client, nil }, client.settings, clock, nil, nil)
	t.Cleanup(writer.Close)
	world := newTestAgentsHarness(t, client, func(args *HarnessArgs) {
		args.Clock, args.OpenRuns = clock, openRuns
		args.Skill.(*AgentsHarnessSkill).statusWriter = func() (*AgentStatusWriter, error) { return writer, nil }
		args.TurnHooks = map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook}
	})
	return &testUnnamedAgents{t: t, cards: cards, world: world}
}

// An open agent that was given no name.
func (self *testUnnamedAgents) open() HarnessAgent {
	self.t.Helper()
	agent, err := self.world.harness.NewAgent(self.t.Context(), &HarnessAgentSpec{Model: harnessTestModel})
	if err != nil {
		self.t.Fatal(err)
	}
	return agent
}

// A connected harness's subagent in its first model call, which ends only with the subagent, once a status of its run is
// written.
func (self *testUnnamedAgents) subagent() *HarnessSubagent {
	self.t.Helper()
	self.world.router.script(&harnessScriptedCall{events: harnessTextCall("never read").events, release: make(chan struct{})})
	subagent, err := self.world.harness.StartSubagent(self.t.Context(), &HarnessSubagentStart{
		Asker: &RunAsker{Agent: "builder", Depth: 1}, Model: harnessTestModel, Task: "summarize the release notes"})
	if err != nil {
		self.t.Fatal(err)
	}
	<-self.world.router.called
	if err := subagent.agent.awaitRunStatus(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	return subagent
}

// Why a child of agent's on another device would end now, by the check that both devices make for as long as it runs. Nil
// for one that goes on.
func (self *testUnnamedAgents) childRefusal(agent *harnessAgent) error {
	self.t.Helper()
	harness := self.world.harness
	deadline, current := agent.remoteChildWrapAt(harness.clock.Now())
	if !current {
		self.t.Fatalf("%s may start no child now", agent.name)
	}
	offer, err := harness.childOffer(self.t.Context(), agent, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel,
		Instructions: "Summarize this task", Deadline: deadline})
	if err != nil {
		self.t.Fatal(err)
	}
	return harness.childAncestryRefusal(self.t.Context(), offer, HarnessRunOrigin(agent.run.Id(), agent.id, agent.run.Tainted()), self.cards.laptop)
}

// How many agent repos were made.
func (self *testUnnamedAgents) repoCount() int {
	self.cards.stateLock.Lock()
	defer self.cards.stateLock.Unlock()
	return len(slices.DeleteFunc(slices.Clone(self.cards.created), func(kind protocol.RepoKind) bool {
		return kind != protocol.RepoKind_REPO_KIND_AGENT
	}))
}

// Two subagents at work at once: the second's status doesn't take the place of the one that the first's child on another
// device is held to. The agents after them have their names, cards and repos again.
func TestHarnessUnnamedAgentsKeepTheirChildren(t *testing.T) {
	agents := newTestUnnamedAgents(t, nil)
	first, second := agents.subagent(), agents.subagent()
	for i, subagent := range []*HarnessSubagent{first, second} {
		if err := agents.childRefusal(subagent.agent); err != nil {
			t.Errorf("the child of subagent %d ends while the other works: %v", i+1, err)
		}
	}
	if first.agent.name != "agent" || second.agent.name != "agent-2" {
		t.Errorf("the two stand as %s and %s", first.agent.name, second.agent.name)
	}
	first.Stop()
	second.Stop()
	for _, want := range []string{"agent", "agent-2"} {
		if name := agents.open().Name(); name != want {
			t.Errorf("an agent after them is %s, want %s", name, want)
		}
	}
	if count := agents.repoCount(); count != 2 {
		t.Errorf("%d agent repos for two agents at once", count)
	}
}

// One that starts while another is about to write its card doesn't take that one's name, and no start holds a name after
// its end.
func TestHarnessUnnamedAgentsStartAtOnce(t *testing.T) {
	agents := newTestUnnamedAgents(t, nil)
	var second HarnessAgent
	var secondErr error
	agents.cards.beforeWrite = func() {
		second, secondErr = agents.world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel})
	}
	first := agents.open()
	if secondErr != nil {
		t.Fatal(secondErr)
	}
	if first.Name() != "agent" || second.Name() != "agent-2" {
		t.Errorf("the two stand as %s and %s", first.Name(), second.Name())
	}
	if names := len(agents.world.harness.heldNames); names != 0 {
		t.Errorf("%d names are held after the starts", names)
	}
}

// A session that a restart has yet to take up again comes back under its own name, so a new one doesn't have it.
func TestHarnessUnnamedAgentLeavesTheNameOfARunToReopen(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	if err := openRuns.Put(&harnessOpenRun{AgentId: NewId(), RunId: NewId(), Name: "agent"}); err != nil {
		t.Fatal(err)
	}
	if name := newTestUnnamedAgents(t, openRuns).open().Name(); name != "agent-2" {
		t.Errorf("the new session is %s", name)
	}
}

// More agents than a name has suffixes: the next one starts all the same, under the name that all of them had before.
func TestHarnessUnnamedAgentStartsPastTheLastSuffix(t *testing.T) {
	agents := newTestUnnamedAgents(t, nil)
	agents.cards.settings.NameSuffixMax = 2
	for _, want := range []string{"agent", "agent-2", "agent"} {
		if name := agents.open().Name(); name != want {
			t.Errorf("an agent is %s, want %s", name, want)
		}
	}
}
