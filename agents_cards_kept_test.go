//go:build !ios_extension && !sidecar_http

package sidecar

// What a watch of an agents repo reads: a card again only once it moved (agents_cards_kept.go), counted by the
// requests its passes make of evs.

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	// the card that moved has a version more to read by now, and each card is walked to its first version again, since its
	// writer was judged otherwise by the pass before
	nothing := pass("the first pass that keeps nothing", agentCount, nil)
	// how far a card was judged the client keeps (agents_walk.go), and never what evs gave for it: its newest version is
	// asked for and the bytes of the one taken are read again at each pass
	if again := pass("a pass that kept nothing", agentCount, nil); nothing < first || again != 2*agentCount {
		t.Errorf("two passes that keep nothing read %d and %d paths, the first of all %d", nothing, again, first)
	}
}

// A walk of a card asks for one version a step (agents_walk.go), and each step's answer is kept as that step's own: the
// next pass walks the same versions in the same order, and reads none of them again.
func TestAKeptWalkOfACardReadsNoStepAgain(t *testing.T) {
	env := newTestAgentCardsKeptEnv(t)
	for _, model := range []string{"local-gemma", "local-qwen", "local-llama"} {
		env.write(t, &AgentCard{Name: "helper", Model: model})
	}
	repo, kept := env.place.agentsRepo.(*EvsRepo), newAgentCardsKept(env.client)
	pass := func(what string) int {
		t.Helper()
		before := env.pathReads
		kept.begin(t.Context(), repo)
		walk, versions := &agentPathWalk{path: AgentCardPath("helper")}, []uint64{}
		// one step more than the card has versions, so that a walk that never ends fails here
		for range 4 {
			version, err := walk.next(t.Context(), &agentCardsKeptRepo{EvsRepo: repo, kept: kept})
			if err != nil {
				t.Fatalf("%s: below %v: %v", what, versions, err)
			}
			if version == nil {
				break
			}
			versions = append(versions, version.Version)
		}
		if !slices.Equal(versions, []uint64{3, 2, 1}) {
			t.Fatalf("%s: the card's versions are %v", what, versions)
		}
		return env.pathReads - before
	}
	if first := pass("the first pass"); first < 3 {
		t.Fatalf("the first pass read %d steps of 3", first)
	}
	if again := pass("a pass with no push since"); again != 0 {
		t.Errorf("a pass with no push since read %d steps again", again)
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

// DUE-18. A device writes the statuses of all its agents to a repo that each write moves. The card read for one is kept
// for that agent's next, whichever agents' statuses come between, and read again only once it moved. Past the bound the
// cards of the other agents make room.
func TestAgentStatusReadsACardAgainOnlyOnceItMoved(t *testing.T) {
	const agentCount = 8
	env := newTestAgentCardsKeptEnv(t)
	names := []AgentName{}
	for n := range agentCount {
		names = append(names, AgentName(fmt.Sprintf("helper-%d", n)))
		env.write(t, &AgentCard{Name: names[n], Model: "local-gemma"})
	}
	moveCount := 0
	reads := func(what string, name AgentName, wantModel string) int {
		t.Helper()
		// another push of the repo before each write, as another agent's status is
		moveCount += 1
		env.write(t, &AgentCard{Name: AgentName(fmt.Sprintf("other-%d", moveCount)), Model: "local-gemma"})
		before := env.pathReads
		read, err := env.client.statusCard(t.Context(), env.place, name)
		if err != nil || read.Card.Name != name || read.Card.Model != wantModel {
			t.Fatalf("%s: %s: %+v, %v, want one of %s", what, name, read, err, wantModel)
		}
		return env.pathReads - before
	}
	for _, name := range names {
		if reads("the first status", name, "local-gemma") == 0 {
			t.Errorf("the first status of %s read no card", name)
		}
	}
	for _, name := range names {
		if count := reads("the second status", name, "local-gemma"); count != 0 {
			t.Errorf("the second status of %s read its card again, %d reads", name, count)
		}
	}
	env.write(t, &AgentCard{Name: names[3], Model: "local-qwen"})
	if reads("a status after the card moved", names[3], "local-qwen") == 0 {
		t.Error("the card that moved came of no read")
	}
	if count := reads("a status after another card moved", names[4], "local-gemma"); count != 0 {
		t.Errorf("a card that did not move was read again, %d reads", count)
	}
	// none is written under the kept card of an agent that retired since, or whose sidecar the config no longer gives the
	// member, and the card of one that stands again is read
	refused := func(what string, name AgentName) {
		t.Helper()
		if read, err := env.client.statusCard(t.Context(), env.place, name); !errors.Is(err, ErrAgentCardAbsent) {
			t.Errorf("%s: %+v, %v, want %v", what, read, err, ErrAgentCardAbsent)
		}
	}
	env.write(t, &AgentCard{Name: names[5], Model: "local-gemma", Retired: time.Unix(1700003600, 0).UTC()})
	refused("a status of an agent that retired", names[5])
	env.write(t, &AgentCard{Name: names[5], Model: "local-gemma"})
	if reads("a status once the agent stands again", names[5], "local-gemma") == 0 {
		t.Error("the card that stands again came of no read")
	}
	delete(env.world.members, env.signerId)
	refused("a status after the config gave the sidecar up", names[4])
	env.world.members[env.signerId] = env.place.memberId
	if count := reads("a status once the config gives the sidecar again", names[4], "local-gemma"); count != 0 {
		t.Errorf("a card judged anew was read again, %d reads", count)
	}
	// one write beside another reads for itself
	env.client.statusCardsToken <- struct{}{}
	if reads("a status beside another", names[4], "local-gemma") == 0 {
		t.Error("a status beside another read what that one keeps")
	}
	<-env.client.statusCardsToken
	// room for the cards of two agents
	kept := env.client.statusCards
	env.client.settings.CardKeptByteCount = kept.byteCount / agentCount * 2
	kept.answers, kept.byteCount = map[agentCardQuestion]*agentCardAnswer{}, 0
	for _, name := range names[:3] {
		if reads("a status past the bound", name, "local-gemma") == 0 {
			t.Errorf("%s was read from cards that were let go", name)
		}
		if env.client.settings.CardKeptByteCount < kept.byteCount {
			t.Errorf("%d bytes of cards are kept, past the %d of the bound", kept.byteCount, env.client.settings.CardKeptByteCount)
		}
	}
	if count := reads("the next status of the last card", names[2], "local-gemma"); count != 0 {
		t.Errorf("the last card made no room for itself, %d reads", count)
	}
	if reads("the next status of the first card", names[0], "local-gemma") == 0 {
		t.Error("a card that made room for another was still kept")
	}
}

// A repo that counts the reads of each path's history.
type testAgentsCountedRepo struct {
	AgentsRepoAccess
	historyCounts map[string]int
}

// Counts the read by its path. One that goes on below an answer is the same read's, which walks the path a version at a
// time (agents_walk.go).
func (self *testAgentsCountedRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.After == nil {
		self.historyCounts[args.Path] += 1
	}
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
