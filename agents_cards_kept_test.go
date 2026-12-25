//go:build !ios_extension && !sidecar_http

package sidecar

// What a watch of an agents repo reads: a card again only once it moved (agents_cards_kept.go), counted by the
// requests its passes make of evs.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An agents repo on a real evs repo, one device's cards in it and another's reads of it.
type testAgentCardsKeptEnv struct {
	writer   *evsTestWriter
	world    *testAgentCardsWorld
	client   *AgentsClient
	signerId Id
	place    *agentsPlace
	// the read requests that named a path
	pathReads int
}

// A repo with one writer and a reader of its own, the reads that name a path counted.
func newTestAgentCardsKeptEnv(t *testing.T) *testAgentCardsKeptEnv {
	t.Helper()
	writer, world := newEvsTestWriter(t), newTestAgentCardsWorld(t)
	signerId, memberId := writer.world.signer.sidecarId, testConfigId("kept member")
	world.members[signerId] = memberId
	env := &testAgentCardsKeptEnv{writer: writer, world: world, client: world.client(signerId), signerId: signerId}
	env.place = &agentsPlace{sidecarId: signerId, authority: &testAgentsAuthority{world: world}, memberId: memberId,
		agentsRepoId: writer.world.repoId, agentsRepo: writer.otherWriter(t, "kept reader").repo}
	writer.world.beforeRead = func(read *protocol.EvsReadRequest) {
		if 0 < len(read.GetPaths()) {
			env.pathReads += 1
		}
	}
	return env
}

// Writes card as the device's own.
func (self *testAgentCardsKeptEnv) write(t *testing.T, card *AgentCard) {
	t.Helper()
	card.AgentId, card.SidecarId, card.Host = testConfigId(string(card.Name)), self.signerId, "laptop"
	card.Harness, card.Started = "ur 1.0", time.Unix(1700000000, 0).UTC()
	data, err := EncodeAgentCard(card, self.client.settings)
	if err != nil {
		t.Fatal(err)
	}
	// the writer's own reads are none of the reader's
	before := self.pathReads
	if _, err := self.writer.write(t, AgentCardPath(card.Name), data); err != nil {
		t.Fatal(err)
	}
	self.pathReads = before
}

// A pass of a watch reads the cards that moved since its last and no other, so one more agent costs a watch of hundreds
// one card and not hundreds. What it kept it judges anew: a writer the config no longer gives the member counts no more.
func TestAgentWatchReadsACardAgainOnlyOnceItMoved(t *testing.T) {
	const agentCount = 12
	env := newTestAgentCardsKeptEnv(t)
	world, client, signerId, memberId := env.world, env.client, env.signerId, env.place.memberId
	names := []AgentName{}
	write := func(n int, model string) {
		t.Helper()
		env.write(t, &AgentCard{Name: AgentName(fmt.Sprintf("helper-%d", n)), Model: model})
	}
	for n := range agentCount {
		write(n, "local-gemma")
		names = append(names, AgentName(fmt.Sprintf("helper-%d", n)))
	}
	kept := newAgentCardsKept(client)
	pass := func(what string, wantCards int, wantModels map[string]int) int {
		t.Helper()
		before := env.pathReads
		readCard := kept.cardReader(t.Context(), env.place)
		cards, models := 0, map[string]int{}
		for _, name := range names {
			// as a watch does, which asks for one card at several places of a pass
			for range 2 {
				read, err := readCard(name)
				if err != nil {
					t.Fatalf("%s: %s: %v", what, name, err)
				}
				if read.Card != nil {
					cards += 1
					models[read.Card.Model] += 1
				}
			}
		}
		if cards != 2*wantCards {
			t.Errorf("%s: %d of %d cards stand, want %d", what, cards/2, len(names), wantCards)
		}
		for model, count := range wantModels {
			if models[model] != 2*count {
				t.Errorf("%s: %d cards of %s, want %d", what, models[model]/2, model, count)
			}
		}
		return env.pathReads - before
	}
	first := pass("the first pass", agentCount, nil)
	if first < agentCount {
		t.Fatalf("the first pass read %d paths of %d cards", first, agentCount)
	}
	if again := pass("a pass with no push since", agentCount, nil); again != 0 {
		t.Errorf("a pass with no push since the last read %d paths", again)
	}
	write(3, "local-qwen")
	if moved := pass("a pass after one card moved", agentCount, map[string]int{"local-qwen": 1, "local-gemma": agentCount - 1}); moved == 0 || first/agentCount*2+1 < moved {
		t.Errorf("one moved card cost %d reads of paths, the first pass's %d cards %d", moved, agentCount, first)
	}
	delete(world.members, signerId)
	pass("a pass after the config gave the writer up", 0, nil)
	world.members[signerId] = memberId
	client.settings.CardKeptByteCount = 0
	kept = newAgentCardsKept(client)
	// the card that moved has a version more to read by now
	nothing := pass("the first pass that keeps nothing", agentCount, nil)
	if again := pass("a pass that kept nothing", agentCount, nil); nothing < first || again != nothing {
		t.Errorf("two passes that keep nothing read %d and %d paths, the first of all %d", nothing, again, first)
	}
}

// A run that starts hundreds of helpers registers each as a child of one agent, whose card is read once and again only
// once it moved, though every helper's own card moves the repo.
func TestAgentRegisterReadsAParentsCardOnce(t *testing.T) {
	env := newTestAgentCardsKeptEnv(t)
	firstRepoId, secondRepoId := testConfigId("boss repo"), testConfigId("boss repo two")
	env.world.agentRepos[firstRepoId], env.world.agentRepos[secondRepoId] = env.place.memberId, env.place.memberId
	env.write(t, &AgentCard{Name: "boss", Model: "local-gemma", AgentRepo: firstRepoId})
	parentRepo := func(what string, wantRepoId Id) int {
		t.Helper()
		before := env.pathReads
		repoId, err := env.client.parentRepo(t.Context(), env.place, "boss")
		if err != nil || repoId != wantRepoId {
			t.Fatalf("%s: %s, %v, want %s", what, repoId, err, wantRepoId)
		}
		return env.pathReads - before
	}
	first := parentRepo("the first child", firstRepoId)
	if first == 0 {
		t.Fatal("the first child's registration read no card")
	}
	for n := range 5 {
		env.write(t, &AgentCard{Name: AgentName(fmt.Sprintf("helper-%d", n)), Model: "local-gemma", Parent: "boss"})
		if reads := parentRepo("a later child", firstRepoId); reads != 0 {
			t.Errorf("child %d read its parent's card again, %d reads", n+2, reads)
		}
	}
	env.write(t, &AgentCard{Name: "boss", Model: "local-gemma", AgentRepo: secondRepoId})
	if reads := parentRepo("a child after the parent's card moved", secondRepoId); reads == 0 {
		t.Error("the parent's new card came of no read")
	}
	// one registration beside another reads for itself
	env.client.parentCardsToken <- struct{}{}
	if reads := parentRepo("a child beside another", secondRepoId); reads == 0 {
		t.Error("a registration beside another read what that one keeps")
	}
	<-env.client.parentCardsToken
}

// A repo that counts the reads of each path's history.
type testAgentsCountedRepo struct {
	AgentsRepoAccess
	historyCounts map[string]int
}

// Counts the read by its path.
func (self *testAgentsCountedRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	self.historyCounts[args.Path] += 1
	return self.AgentsRepoAccess.History(ctx, args)
}

// A pass of the deposit watch reads each card once: to lease the repos of the agents and the person, and to ingest from
// the same ones.
func TestDepositWatchReadsEachCardOnceAPass(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	historyCounts := map[string]int{}
	access := env.laptop.args.Repo
	env.laptop.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentsCountedRepo{AgentsRepoAccess: access(repoId), historyCounts: historyCounts}
	}
	watch := &AgentDepositWatch{client: env.laptop, args: &AgentDepositWatchArgs{Ingest: &AgentIngestArgs{Agents: []AgentName{"fix", "orchestrator"}, Me: true}},
		ctx: env.world.ctx, wake: make(chan struct{}, 1), subscriptions: map[Id]*EvsSubscription{}, cards: newAgentCardsKept(env.laptop)}
	for pass := 1; pass <= 2; pass += 1 {
		if _, err := watch.pass(); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		for _, name := range []AgentName{"fix", "orchestrator", AgentNameMe} {
			if count := historyCounts[AgentCardPath(name)]; count != pass {
				t.Errorf("%d passes read the card of %s %d times", pass, name, count)
			}
		}
	}
}
