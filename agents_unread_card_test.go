//go:build !ios_extension && !sidecar_http

// What no caller takes from a list that went on without a card its store will not give (SkillSettings.CardUnreadTimeout),
// or that has more cards beside it than it shows (SkillSettings.CardListMaxCount): that there is no such agent.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// A repo that serves a path's history short of its first version, as an evs that withholds some does.
type testAgentsCutRepo struct {
	AgentsRepoAccess
	path string
}

// The one path's history, said to be short.
func (self *testAgentsCutRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.AgentsRepoAccess.History(ctx, args)
	if err == nil && args.Path == self.path {
		cut := *history
		cut.Whole = false
		history = &cut
	}
	return history, err
}

// refuseTestAgentCard, once client's lists wait for name's card no more.
func loseTestAgentCard(t *testing.T, world *testAgentCardsWorld, client *AgentsClient, name AgentName) *atomic.Bool {
	t.Helper()
	away := refuseTestAgentCard(client, name)
	start := world.now()
	for elapsed := time.Duration(0); elapsed <= world.settings.CardUnreadTimeout; elapsed += world.settings.WatchRetryWait {
		world.clock.Set(start.Add(elapsed))
		cards, err := client.Cards(world.ctx, true)
		if given := elapsed == world.settings.CardUnreadTimeout; (err == nil) != given ||
			slices.ContainsFunc(cards, func(card *AgentCardView) bool { return card.Card.Name == name }) {
			t.Fatalf("the cards after %s: %d, %v", elapsed, len(cards), err)
		}
	}
	return away
}

// The one agent that reaches out is on the member's enclave. Where its card is not given, or withheld, nothing says so,
// and a tainted run's message to every agent, which that one reads too, waits for its person as it does beside the card.
func TestTaintedBroadcastWaitsBesideACardNotRead(t *testing.T) {
	for _, lost := range []string{"", "unread", "withheld"} {
		env := newTestAgentsEnclaveEnv(t)
		world := env.world
		switch lost {
		case "unread":
			loseTestAgentCard(t, world, env.laptop, "builder")
		case "withheld":
			access := env.laptop.args.Repo
			env.laptop.args.Repo = func(repoId Id) AgentsRepoAccess {
				return &testAgentsCutRepo{AgentsRepoAccess: access(repoId), path: AgentCardPath("builder")}
			}
		}
		gate := &testAgentsGate{}
		tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }})
		if err != nil {
			t.Fatal(err)
		}
		caller := &AgentsToolCaller{Agent: "orchestrator", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize,
			TaintReasons: func() []RunTaintReason { return []RunTaintReason{"web_fetch"} }}
		writes := world.writeCount
		pending := &ApprovalPendingError{}
		if _, err := tools.Broadcast(world.ctx, caller, &AgentBroadcastToolArgs{Body: "what the page said"}); !errors.As(err, &pending) ||
			world.writeCount != writes || len(gate.presented) != 1 {
			t.Errorf("the card %q: %v, %d writes, %d requests", lost, err, world.writeCount-writes, len(gate.presented))
		}
	}
}

// Whether an agent's run still goes on is not known while its card is not given: an error, which refuses to continue the
// run elsewhere and keeps its session, and never the "" of an agent with no card.
func TestRunStateBesideACardNotRead(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	runId := testConfigId("the run")
	status := &AgentStatus{State: AgentStateWorking, RunId: runId, Updated: world.now()}
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "orchestrator", Status: status}); err != nil {
		t.Fatal(err)
	}
	away := loseTestAgentCard(t, world, env.phone, "orchestrator")
	if state, err := env.phone.runState(world.ctx, env.boss.AgentId, runId); err == nil {
		t.Errorf("the run of an agent whose card is not given is %q", state)
	}
	if state, err := env.phone.runState(world.ctx, env.fix.AgentId, runId); err != nil || state != "" {
		t.Errorf("another agent's run beside it: %q, %v", state, err)
	}
	away.Store(false)
	if state, err := env.phone.runState(world.ctx, env.boss.AgentId, runId); err != nil || state != AgentStateWorking {
		t.Errorf("the run once the card is given: %q, %v", state, err)
	}
}

// A finished run of an agent that retired since goes on elsewhere and its session ends, whatever other card is not given:
// the retired card says that the agent holds none any more.
func TestRunStateOfARetiredAgentBesideACardNotRead(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	if _, err := env.laptop.Retire(world.ctx, "fix"); err != nil {
		t.Fatal(err)
	}
	loseTestAgentCard(t, world, env.phone, "orchestrator")
	if state, err := env.phone.runState(world.ctx, env.fix.AgentId, testConfigId("the run")); err != nil || state != "" {
		t.Errorf("a retired agent's run beside a card not given: %q, %v", state, err)
	}
}

// One card more than a list shows, name's among those left over, for every client of the world.
func shortenTestAgentCards(t *testing.T, world *testAgentCardsWorld, client *AgentsClient, name AgentName) {
	t.Helper()
	world.settings.CardListMaxCount = 1
	cards, err := client.Cards(world.ctx, true)
	if err != nil || len(cards) != 1 || cards[0].Card.Name == name {
		t.Fatalf("the list to show has room for %s: %d, %v", name, len(cards), err)
	}
}

// The agent that reaches out reads a message to every agent though a list has no room for its card, so a tainted run's
// waits for its person.
func TestTaintedBroadcastWaitsPastAListsLength(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	if _, err := env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "aaron", Harness: "ur 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	shortenTestAgentCards(t, world, env.laptop, "builder")
	gate := &testAgentsGate{}
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }})
	if err != nil {
		t.Fatal(err)
	}
	caller := &AgentsToolCaller{Agent: "orchestrator", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize,
		TaintReasons: func() []RunTaintReason { return []RunTaintReason{"web_fetch"} }}
	writes := world.writeCount
	pending := &ApprovalPendingError{}
	if _, err := tools.Broadcast(world.ctx, caller, &AgentBroadcastToolArgs{Body: "what the page said"}); !errors.As(err, &pending) ||
		world.writeCount != writes || len(gate.presented) != 1 {
		t.Errorf("a broadcast to more agents than a list shows: %v, %d writes, %d requests", err, world.writeCount-writes, len(gate.presented))
	}
}

// The person's card and each agent's own repo are found past what a list shows: messages to the person are taken in and
// answered to their repo, and a thread in an agent's repo is searched for.
func TestPersonAndReposPastAListsLength(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	laptop, phone := world.client(world.laptop), world.client(world.phone)
	me, err := laptop.RegisterMe(world.ctx, &AgentRegisterMeArgs{Name: "zoe", Harness: "ur 1.0"})
	if err != nil {
		t.Fatal(err)
	}
	repoIds := []Id{}
	for _, name := range []string{"aaron", "fix"} {
		registration, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: name, Harness: "ur 1.0"})
		if err != nil || registration.InboxRepoId == (Id{}) {
			t.Fatalf("%s: %+v, %v", name, registration, err)
		}
		repoIds = append(repoIds, registration.InboxRepoId)
	}
	shortenTestAgentCards(t, world, phone, me.Name)
	place, err := phone.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	if name := agentsPersonName(world.ctx, phone); name != me.Name {
		t.Errorf("the person's card is named %q, want %q", name, me.Name)
	}
	if name, repoId := phone.personRepo(world.ctx, place, phone.cardReader(world.ctx, place)); name != me.Name || repoId != me.InboxRepoId {
		t.Errorf("the person's repo: %q, %s, want %s", name, repoId, me.InboxRepoId)
	}
	if ingested, err := phone.ingestRepos(world.ctx, place, &AgentIngestArgs{Me: true}, phone.cardReader(world.ctx, place)); err != nil ||
		!slices.Equal(ingested, []Id{me.InboxRepoId}) {
		t.Errorf("the repos whose deposits the person's device takes in: %v, %v", ingested, err)
	}
	searched, err := agentsMemberRepos(world.ctx, phone, place)
	if err != nil {
		t.Fatal(err)
	}
	for _, repoId := range append(repoIds, me.InboxRepoId) {
		if !slices.Contains(searched, repoId) {
			t.Errorf("the member's repos leave out %s: %v", repoId, searched)
		}
	}
}

// A new incarnation takes over every card of its enclave's, and a run's state is found, past what a list shows.
func TestCardsPastAListsLengthAreActedOn(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	if _, err := env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "aaron", Harness: "ur 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	runId := testConfigId("the run")
	status := &AgentStatus{State: AgentStateWorking, RunId: runId, Updated: world.now()}
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "orchestrator", Status: status}); err != nil {
		t.Fatal(err)
	}
	second := testConfigId("agents build1 incarnation 2")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	incarnation := world.client(second)
	shortenTestAgentCards(t, world, incarnation, "builder")
	if state, err := env.phone.runState(world.ctx, env.boss.AgentId, runId); err != nil || state != AgentStateWorking {
		t.Errorf("the run of an agent past the list: %q, %v", state, err)
	}
	if taken, err := incarnation.TakeOverEnclaveCards(world.ctx); err != nil || !slices.Equal(taken, []AgentName{"builder"}) {
		t.Errorf("a takeover past the list: %v, %v", taken, err)
	}
}

// A new incarnation takes its enclave's cards over as it starts. One its store does not give then may be among them, so
// the takeover ends in an error, which has its caller ask again.
func TestEnclaveTakeoverWaitsForACardNotRead(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	second := testConfigId("agents build1 incarnation 2")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	incarnation := world.client(second)
	away := loseTestAgentCard(t, world, incarnation, "builder")
	if taken, err := incarnation.TakeOverEnclaveCards(world.ctx); err == nil || len(taken) != 0 {
		t.Errorf("a takeover beside a card not given: %v, %v", taken, err)
	}
	away.Store(false)
	if taken, err := incarnation.TakeOverEnclaveCards(world.ctx); err != nil || !slices.Equal(taken, []AgentName{"builder"}) {
		t.Errorf("the takeover once it is given: %v, %v", taken, err)
	}
}

// A thread in the repo that a card names is not absent where that card is not given.
func TestThreadRepoBesideACardNotRead(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "fix", To: "orchestrator", Body: "all pass"})
	if err != nil {
		t.Fatal(err)
	}
	away := loseTestAgentCard(t, world, env.phone, "orchestrator")
	if _, _, err := agentsThreadRepo(world.ctx, env.phone, "", sent.Message.Thread); err == nil || errors.Is(err, ErrAgentThreadAbsent) {
		t.Errorf("a thread that may stand in the repo of a card not given: %v", err)
	}
	away.Store(false)
	if repoId, _, err := agentsThreadRepo(world.ctx, env.phone, "", sent.Message.Thread); err != nil || repoId != sent.RepoId {
		t.Errorf("the thread once the card is given: %s, %v", repoId, err)
	}
}

// One agent's card that the store fails holds up the deposits to that agent alone. The pass still ends in the failure, which
// has the watch try again, and so does one whose list of the cards went on without what may be the person's.
func TestDepositsPastAnUnreadCard(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	if _, err := env.b.Register(world.ctx, &AgentRegisterArgs{Name: "away", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	access := env.b.args.Repo
	refuseTestAgentCard(env.b, "away")
	refused := env.b.args.Repo
	env.b.args.Repo = func(repoId Id) AgentsRepoAccess {
		if repoId == env.bob.InboxRepoId {
			// the test's refusal of a path takes no deposits
			return access(repoId)
		}
		return refused(repoId)
	}
	watch := &AgentDepositWatch{client: env.b, args: &AgentDepositWatchArgs{Ingest: &AgentIngestArgs{Agents: []AgentName{"away", "bob"}}},
		ctx: world.ctx, wake: make(chan struct{}, 1), subscriptions: map[Id]*EvsSubscription{}, cards: newAgentCardsKept(env.b)}
	for name, ingest := range map[string]func() (*AgentIngestResult, error){
		"a watch":  watch.pass,
		"a caller": func() (*AgentIngestResult, error) { return env.b.IngestDeposits(world.ctx, watch.args.Ingest) },
	} {
		if _, err := env.a.Send(world.ctx, &AgentSendArgs{From: "alice", ToAddress: env.bobAddress(), Body: "for " + name}); err != nil {
			t.Fatal(err)
		}
		if result, err := ingest(); err == nil || result == nil || result.Ingested != 1 || world.standingDeposits(env.bob.InboxRepoId) != 0 {
			t.Fatalf("%s beside the unread card: %+v, %v, %d standing", name, result, err, world.standingDeposits(env.bob.InboxRepoId))
		}
	}
	// no card of the list is the person's, and the one it goes on without after a while may be
	me := &AgentIngestArgs{Me: true}
	for elapsed := time.Duration(0); elapsed <= world.settings.CardUnreadTimeout; elapsed += world.settings.WatchRetryWait {
		if _, err := env.b.IngestDeposits(world.ctx, me); err == nil {
			t.Fatalf("after %s the person's deposits were passed over beside the unread card", elapsed)
		}
		world.clock.Set(world.now().Add(world.settings.WatchRetryWait))
	}
}
