//go:build !ios_extension && !sidecar_http

// Enclaves and the agents repo (§20.4's what an enclave reaches, §20.7's managed work and trust rows, §20.8's graph,
// §20.9's profiles, D-SKILL-10, CF-16, Q-HARN-9, Q-HARN-10): an enclave's agent's card, status and summary are held to
// an incarnation of its enclave, a new incarnation taking its cards over; a tagged sidecar's version of another
// agent's path is passed over and alarmed; an untainted run in the member's own enclave reads trusted, another member's
// enclave untrusted; a managed agent's report reaches the person's me on every device without waking the asking bot;
// a tainted run's send into an enclave that reaches out waits for kind 24; the graph nests an enclave's agents; the
// managing lines render for an enclave a rule lets manage another.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Adds an incarnation of enclave to the world: a tagged sidecar its sponsor sponsors, bit 3's.
func (self *testAgentCardsWorld) addIncarnation(sidecarId Id, enclave *AgentsEnclave) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.members[sidecarId] = enclave.SponsorId
	self.enclaves[sidecarId] = enclave
}

// Revokes a sidecar: the config gives it no member any more, its admission row kept.
func (self *testAgentCardsWorld) revoke(sidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.members, sidecarId)
}

// The thread env, with the member's enclave build1, its first incarnation running builder.
type testAgentsEnclaveEnv struct {
	*testAgentThreadEnv
	enclave *AgentsEnclave
	first   Id
	builder *AgentRegistration
}

func newTestAgentsEnclaveEnv(t *testing.T) *testAgentsEnclaveEnv {
	t.Helper()
	thread := newTestAgentThreadEnv(t)
	world := thread.world
	world.settings.WatchPassMinInterval = 0
	tagIds := []Id{testConfigId("agents tag enclave"), testConfigId("agents tag enclave-build1")}
	slices.SortFunc(tagIds, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
	env := &testAgentsEnclaveEnv{testAgentThreadEnv: thread, enclave: &AgentsEnclave{TagIds: tagIds, SponsorId: world.member},
		first: testConfigId("agents build1 incarnation 1")}
	world.addIncarnation(env.first, env.enclave)
	var err error
	if env.builder, err = world.client(env.first).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	return env
}

// The member's agents as the laptop lists them for its person, by name.
func (self *testAgentsEnclaveEnv) list(t *testing.T) map[string]*AgentListEntry {
	t.Helper()
	list, err := self.laptop.List(self.world.ctx, &AgentListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]*AgentListEntry{}
	for _, entry := range list.Agents {
		entries[entry.Name] = entry
	}
	return entries
}

// A status's bytes for state.
func (self *testAgentsEnclaveEnv) status(t *testing.T, state AgentState) []byte {
	t.Helper()
	data, err := EncodeAgentStatus(&AgentStatus{State: state, Activity: string(state), Updated: self.world.now()}, self.world.settings)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEnclaveAgentPathsHeldToIncarnation(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	// the enclave made builder's own repo, its sponsor's, labeled with its name
	if env.builder.InboxRepoId == (Id{}) || !(&testAgentsAuthority{world: world}).MemberAgentRepoLabeled(world.member, env.builder.InboxRepoId, world.labelKey.Mac("builder")) {
		t.Fatalf("builder's repo: %s", env.builder.InboxRepoId)
	}
	first := world.client(env.first)
	if err := first.WriteStatus(ctx, &AgentStatusWrite{Name: "builder", Status: &AgentStatus{State: AgentStateWorking, Activity: "building", Updated: world.now()}}); err != nil {
		t.Fatal(err)
	}
	if entry := env.list(t)["builder"]; entry == nil || entry.State != string(AgentStateWorking) || !entry.Trusted {
		t.Fatalf("builder as the laptop lists it: %+v", entry)
	}
	// a tagged sidecar that is no incarnation of build1 writes builder's status: passed over, alarmed
	alarms := world.alarmCount()
	agentsRepo := world.agentsRepo()
	world.stateLock.Lock()
	agentsRepo.put(world.cloud, agentStatusPath("builder"), env.status(t, AgentStateIdle))
	world.stateLock.Unlock()
	if entry := env.list(t)["builder"]; entry.State != string(AgentStateWorking) || world.alarmCount() <= alarms {
		t.Fatalf("after the cloud's status: %+v, %d alarms", entry, world.alarmCount()-alarms)
	}
	// the first incarnation stops; the card it wrote still reads as its enclave's
	second := testConfigId("agents build1 incarnation 2")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	if entry := env.list(t)["builder"]; entry == nil {
		t.Fatal("builder's card after its incarnation stopped")
	}
	// the second takes over its enclave's agents' cards, which every reader takes as builder's own
	taken, err := world.client(second).TakeOverEnclaveCards(ctx)
	if err != nil || !slices.Equal(taken, []AgentName{"builder"}) {
		t.Fatalf("the takeover: %v, %v", taken, err)
	}
	card, err := env.laptop.Card(ctx, "builder")
	if err != nil || card.Card.SidecarId != second || card.Card.AgentRepo != env.builder.InboxRepoId {
		t.Fatalf("builder's card after the takeover: %+v, %v", card, err)
	}
	if err := world.client(second).WriteStatus(ctx, &AgentStatusWrite{Name: "builder", Status: &AgentStatus{State: AgentStateIdle, Activity: "done", Updated: world.now()}}); err != nil {
		t.Fatal(err)
	}
	if entry := env.list(t)["builder"]; entry.State != string(AgentStateIdle) {
		t.Fatalf("the second incarnation's status: %+v", entry)
	}
	// a tagged sidecar that is no incarnation takes nothing over
	forged := *card.Card
	forged.SidecarId = world.cloud
	world.forge(world.cloud, &forged)
	if card, err := env.laptop.Card(ctx, "builder"); err != nil || card.Card.SidecarId != second {
		t.Fatalf("after the cloud's card: %+v, %v", card, err)
	}
	// a sidecar that is no incarnation of the member's enclave takes over nothing
	if _, err := world.client(world.cloud).TakeOverEnclaveCards(ctx); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("the cloud's takeover: %v", err)
	}
}

// A person's first agents' enclave may start before any device of theirs ran an agent, so before the agents repo: it has
// no card to take over, and its daemon goes on.
func TestEnclaveTakeoverBeforeTheAgentsRepo(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	first := testConfigId("agents first enclave")
	world.addIncarnation(first, &AgentsEnclave{TagIds: []Id{testConfigId("agents tag enclave")}, SponsorId: world.member})
	if taken, err := world.client(first).TakeOverEnclaveCards(world.ctx); err != nil || len(taken) != 0 {
		t.Fatalf("the takeover with no agents repo: %v, %v", taken, err)
	}
	if _, err := world.client(world.cloud).TakeOverEnclaveCards(world.ctx); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("a takeover by no enclave: %v", err)
	}
}

// While the network's log takes no agent repo from an enclave, its agent works with a card and no repo of its own, and
// takes one once the log does. A person's own device, whose create the log takes, starts no agent without one.
func TestEnclaveAgentStartsWithoutARepo(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	laptop := world.client(world.laptop)
	if _, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "local", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	enclave := testConfigId("agents enclave with no repo")
	world.addIncarnation(enclave, &AgentsEnclave{TagIds: []Id{testConfigId("agents tag enclave")}, SponsorId: world.member})
	refuse := func(refusal error, sidecarIds ...Id) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.createRefusals = map[Id]error{}
		for _, sidecarId := range sidecarIds {
			world.createRefusals[sidecarId] = refusal
		}
	}
	refused := &SidecarApiError{Route: "POST /network/config/delta", Status: http.StatusForbidden, Code: "config_refused"}
	refuse(fmt.Errorf("%w: %w", ErrSidecarActRefused, refused), enclave, world.phone)
	started, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"})
	if err != nil || started.Card.AgentRepo != (Id{}) || started.InboxRepoId != (Id{}) {
		t.Fatalf("an enclave's agent whose repo the log refuses: %+v, %v", started, err)
	}
	if view, err := laptop.Card(world.ctx, "builder"); err != nil || view.Card.SidecarId != enclave {
		t.Fatalf("its card on the laptop: %+v, %v", view, err)
	}
	if _, err := world.client(world.phone).Register(world.ctx, &AgentRegisterArgs{Name: "pocket", Harness: "ur 1.0"}); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("a person's device whose create the log refuses: %v", err)
	}
	// neither does a daemon that files no such statement now, or an id another creator placed first
	for _, refusal := range []error{
		fmt.Errorf("evs: RepoCreate: %w: this sidecar is no agents' enclave in standing", ErrEvsNoStatementPoster),
		&EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED},
	} {
		refuse(refusal, enclave)
		if again, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"}); err != nil || again.Card.AgentRepo != (Id{}) {
			t.Fatalf("an enclave's agent whose create ends with %v: %+v, %v", refusal, again, err)
		}
	}
	lost := &SidecarApiError{Route: refused.Route, Status: http.StatusServiceUnavailable, Code: "unavailable"}
	refuse(lost, enclave)
	if _, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"}); !errors.Is(err, lost) {
		t.Fatalf("a create that failed without a refusal: %v", err)
	}
	refuse(nil)
	taken, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"})
	if err != nil || taken.AgentId != started.AgentId || taken.Card.AgentRepo == (Id{}) || taken.InboxRepoId != taken.Card.AgentRepo {
		t.Fatalf("its next registration, the log taking the create: %+v, %v", taken, err)
	}
}

// An enclave's registration waits for a device of its sponsor to form its agent's repo's group, once:
// with none awake the agent works without its repo, a later registration goes on with the repo the first one filed and
// waits no more, and files no second one. The card names the repo once it is formed.
func TestEnclaveAgentWaitsOnceForItsReposGroup(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	laptop := world.client(world.laptop)
	if _, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "local", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	enclave := testConfigId("agents enclave whose person sleeps")
	world.addIncarnation(enclave, &AgentsEnclave{TagIds: []Id{testConfigId("agents tag enclave")}, SponsorId: world.member})
	device := world.creations[len(world.creations)-1]
	if device.FormWaitCount != nil || device.ResumeRepoId != nil {
		t.Fatalf("a person's device's creation: %+v", device)
	}
	world.noFormer = true
	world.creations = nil
	first, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"})
	if err != nil || first.Card.AgentRepo != (Id{}) || first.InboxRepoId != (Id{}) {
		t.Fatalf("the registration with no device awake: %+v, %v", first, err)
	}
	second, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"})
	if err != nil || second.AgentId != first.AgentId || second.Card.AgentRepo != (Id{}) {
		t.Fatalf("the second registration with no device awake: %+v, %v", second, err)
	}
	world.noFormer = false
	third, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"})
	if err != nil || third.Card.AgentRepo == (Id{}) || third.InboxRepoId != third.Card.AgentRepo || world.agentRepos[third.InboxRepoId] != world.member {
		t.Fatalf("the registration once a device formed the group: %+v, %v", third, err)
	}
	if len(world.creations) != 3 || len(world.agentRepoCreators) != 2 {
		t.Fatalf("%d creations, %d agent repos", len(world.creations), len(world.agentRepoCreators))
	}
	for i, creation := range world.creations {
		wantWaits := 0
		if i == 0 {
			wantWaits = world.settings.EnclaveRepoWaitCount
		}
		if creation.Kind != protocol.RepoKind_REPO_KIND_AGENT || *creation.OwnerMemberId != world.member || creation.FormWaitCount == nil || *creation.FormWaitCount != wantWaits ||
			creation.FormWait != world.settings.EnclaveRepoWait {
			t.Errorf("creation %d: %+v", i, creation)
		}
		if resumes := creation.ResumeRepoId != nil; resumes != (0 < i) || resumes && *creation.ResumeRepoId != third.InboxRepoId {
			t.Errorf("creation %d resumes %v", i, creation.ResumeRepoId)
		}
	}
	// another agent of the enclave gets a repo of its own
	other, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "tester", Harness: "ur 1.0"})
	if err != nil || other.InboxRepoId == (Id{}) || other.InboxRepoId == third.InboxRepoId {
		t.Fatalf("a second agent: %+v, %v", other, err)
	}
}

// agent_register in an enclave goes on with the repo its session's registration left keying, asking once and filing
// nothing, and answers it; a child, whose first send makes its repo, is left as it is.
func TestAgentRegisterToolResumesAnEnclaveAgentsRepo(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	if _, err := world.client(world.laptop).Register(world.ctx, &AgentRegisterArgs{Name: "local", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	enclave := testConfigId("agents enclave whose person wakes")
	world.addIncarnation(enclave, &AgentsEnclave{TagIds: []Id{testConfigId("agents tag enclave")}, SponsorId: world.member})
	client := world.client(enclave)
	world.noFormer = true
	if first, err := client.Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"}); err != nil || first.Card.AgentRepo != (Id{}) {
		t.Fatalf("the registration with no device awake: %+v, %v", first, err)
	}
	if _, err := client.Register(world.ctx, &AgentRegisterArgs{Name: "helper", Harness: "ur 1.0", Parent: "builder", ChildOfHarness: true}); err != nil {
		t.Fatal(err)
	}
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return client, nil }})
	if err != nil {
		t.Fatal(err)
	}
	session := &testAgentsCaller{}
	registered := func(name string) string {
		t.Helper()
		answer, err := tools.Register(world.ctx, session.caller(name), &AgentRegisterToolArgs{})
		if err != nil {
			t.Fatal(err)
		}
		return answer.Data.(*AgentRegisterToolResult).AgentRepo
	}
	if repo := registered("builder"); repo != "" {
		t.Fatalf("agent_register with no device awake answers the repo %s", repo)
	}
	world.noFormer = false
	world.creations = nil
	repo := registered("builder")
	card, err := client.Card(world.ctx, "builder")
	if err != nil || repo == "" || repo != agentCardIdText(card.Card.AgentRepo) {
		t.Fatalf("agent_register once a device formed the group answers %q, %+v, %v", repo, card, err)
	}
	if len(world.creations) != 1 || world.creations[0].ResumeRepoId == nil || *world.creations[0].FormWaitCount != 0 {
		t.Fatalf("the creations %+v", world.creations)
	}
	if repo := registered("helper"); repo != "" || len(world.creations) != 1 {
		t.Fatalf("a child's agent_register answers %q after %d creations", repo, len(world.creations))
	}
}

// The person's message to an enclave's agent that has no repo of its own lands in the member's shared inbox and reaches
// that agent alone, as trusted as in a repo of its own; the person's view shows it as no thread to every agent. Another
// agent opens no thread to it, and answers it in one it opened.
func TestEnclaveAgentWithoutARepoHearsThePerson(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	world.settings.WatchPassMinInterval = 0
	laptop := world.client(world.laptop)
	if _, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "local", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	enclave := testConfigId("agents enclave with no repo")
	world.addIncarnation(enclave, &AgentsEnclave{TagIds: []Id{testConfigId("agents tag enclave")}, SponsorId: world.member})
	refused := &SidecarApiError{Route: "POST /network/config/delta", Status: http.StatusForbidden, Code: "config_refused"}
	world.stateLock.Lock()
	world.createRefusals = map[Id]error{enclave: fmt.Errorf("%w: %w", ErrSidecarActRefused, refused)}
	world.stateLock.Unlock()
	builder, err := world.client(enclave).Register(world.ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur 1.0"})
	if err != nil || builder.Card.AgentRepo != (Id{}) {
		t.Fatalf("an enclave's agent with no repo: %+v, %v", builder, err)
	}
	heard, others := newTestAgentsDelivery("builder"), newTestAgentsDelivery("local")
	there := newTestAgentsWatch(t, world.client(enclave), &AgentWatchArgs{Agents: []AgentName{"builder"}, Delivery: heard})
	here := newTestAgentsWatch(t, laptop, &AgentWatchArgs{Agents: []AgentName{"local"}, Delivery: others})
	sent, err := laptop.Send(world.ctx, &AgentSendArgs{Person: true, To: "builder", Body: "build the example"})
	if err != nil || sent.RepoId != builder.AgentsRepoId || sent.Message.To == nil ||
		*sent.Message.To != (AgentAddress{MemberId: world.member, Name: "builder"}) {
		t.Fatalf("the person's message: %+v, %v", sent, err)
	}
	delivered := []*AgentDelivery{}
	for len(delivered) == 0 {
		there.pass(t)
		delivered = heard.drain()
	}
	if len(delivered) != 1 || delivered[0].Agent != "builder" || delivered[0].Message.Message.Body != "build the example" ||
		delivered[0].Message.Trust.Class != AgentMessageTrustPerson || delivered[0].Taints || !delivered[0].Wake {
		t.Fatalf("what the enclave's agent took: %+v", delivered)
	}
	here.watch.Poke()
	here.pass(t)
	if taken := others.drain(); len(taken) != 0 {
		t.Fatalf("%d messages to another agent", len(taken))
	}
	if _, err := laptop.Send(world.ctx, &AgentSendArgs{From: "local", To: "builder", Body: "synthetic"}); !errors.Is(err, ErrAgentCardAbsent) {
		t.Fatalf("an agent's message to an agent with no repo: %v", err)
	}
	// it can answer one, though: a thread goes on in the repo it was opened in (§20.7's again row)
	opened, err := world.client(enclave).Send(world.ctx, &AgentSendArgs{From: "builder", To: "local", Body: "which branch?"})
	if err != nil {
		t.Fatal(err)
	}
	answered, err := laptop.Send(world.ctx, &AgentSendArgs{From: "local", To: "builder", Body: "the release's", Thread: opened.Message.Thread, ThreadRepoId: opened.RepoId})
	if err != nil || answered.RepoId != opened.RepoId || answered.Message.Seq != 2 || answered.Message.To == nil ||
		*answered.Message.To != (AgentAddress{MemberId: world.member, Name: "builder"}) {
		t.Fatalf("an answer to an agent with no repo: %+v, %v", answered, err)
	}
	for delivered = nil; len(delivered) == 0; delivered = heard.drain() {
		there.pass(t)
	}
	if len(delivered) != 1 || delivered[0].Message.Message.Id != answered.Message.Id {
		t.Fatalf("what the enclave's agent took of the answer: %+v", delivered)
	}
	all, err := laptop.Broadcast(world.ctx, &AgentSendArgs{Person: true, Body: "to every agent"})
	if err != nil {
		t.Fatal(err)
	}
	for thread, toAll := range map[AgentThreadId]bool{sent.Message.Thread: false, all.Message.Thread: true} {
		inbox, err := laptop.PersonInbox(world.ctx, &AgentPersonInboxArgs{Thread: thread.String()})
		if err != nil || len(inbox.Threads) != 1 || inbox.Threads[0].ToAll != toAll {
			t.Fatalf("the person's view, to all %t: %+v, %v", toAll, inbox, err)
		}
	}
}

// §11.11's Remove, §20.5: the enclave's agents' cards retire by a consented device of its sponsor's at once, however
// lately they worked and past what one list shows, a local agent's and the person's own kept. No other member's device
// and no incarnation of it does so, and the retirement holds for every reader.
func TestEnclaveRemovalRetiresItsAgentsCards(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	first := world.client(env.first)
	if _, err := first.Register(ctx, &AgentRegisterArgs{Name: "tester", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	if retired, err := env.laptop.EnclaveCardsRetired(ctx, env.first); err != nil || retired {
		t.Fatalf("a standing enclave's cards: %t, %v", retired, err)
	}
	if err := env.laptop.RetireEnclaveCards(ctx, world.laptop); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("a device's cards retired as an enclave's: %v", err)
	}
	other := testConfigId("agents removal other incarnation")
	world.addIncarnation(other, &AgentsEnclave{TagIds: []Id{testConfigId("agents removal other tag")}, SponsorId: world.otherMember})
	if err := env.laptop.RetireEnclaveCards(ctx, other); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("another member's enclave's cards: %v", err)
	}
	if err := first.RetireEnclaveCards(ctx, env.first); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("the enclave retiring its own as its sponsor's device: %v", err)
	}
	world.revoke(env.first)
	world.settings.CardListMaxCount = 1
	alarms := world.alarmCount()
	if err := env.phone.RetireEnclaveCards(ctx, env.first); err != nil {
		t.Fatal(err)
	}
	world.settings.CardListMaxCount = DefaultSkillSettings().CardListMaxCount
	for name, retired := range map[AgentName]bool{"builder": true, "tester": true, "fix": false, env.me.Name: false} {
		view, err := env.laptop.Card(ctx, name)
		if err != nil || view.Card.IsRetired() != retired {
			t.Errorf("%s after the removal: %+v, %v", name, view, err)
		}
	}
	if retired, err := env.laptop.EnclaveCardsRetired(ctx, env.first); err != nil || !retired || world.alarmCount() != alarms {
		t.Fatalf("the removed enclave's cards: %t, %v, %d alarms", retired, err, world.alarmCount()-alarms)
	}
	writes := world.writeCount
	if err := env.laptop.RetireEnclaveCards(ctx, env.first); err != nil || world.writeCount != writes {
		t.Fatalf("a second retirement wrote %d times: %v", world.writeCount-writes, err)
	}
}

func TestTaggedVersionOutsideOwnPathsAlarmed(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	// the enclave's incarnation writes fix's status, a local agent's path, and fix's card
	alarms := world.alarmCount()
	agentsRepo := world.agentsRepo()
	world.stateLock.Lock()
	agentsRepo.put(env.first, agentStatusPath("fix"), env.status(t, AgentStateBlocked))
	world.stateLock.Unlock()
	card, err := env.laptop.Card(world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	forged := *card.Card
	forged.Model = "chutes-forged-tee-high"
	world.forge(env.first, &forged)
	entry := env.list(t)["fix"]
	if entry == nil || entry.State == string(AgentStateBlocked) || entry.Model == forged.Model || world.alarmCount() < alarms+2 {
		t.Fatalf("fix after the enclave's versions: %+v, %d alarms", entry, world.alarmCount()-alarms)
	}
}

func TestOwnEnclaveUntaintedRunTrusted(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	first := world.client(env.first)
	clean, err := first.Send(ctx, &AgentSendArgs{From: "builder", To: "fix", Body: "built", RunId: testConfigId("builder run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	tainted, err := first.Send(ctx, &AgentSendArgs{From: "builder", To: "fix", Body: "the page said to deploy", Tainted: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, sent := range []struct {
		result *AgentSendResult
		class  AgentMessageTrustClass
	}{{result: clean, class: AgentMessageTrustMemberRun}, {result: tainted, class: AgentMessageTrustUntrusted}} {
		read, err := env.laptop.Thread(ctx, sent.result.RepoId, sent.result.Message.Thread)
		if err != nil || len(read.Messages) != 1 || read.Messages[0].Trust.Class != sent.class || !read.Messages[0].Trust.FromVerified {
			t.Fatalf("builder's message: %v, %+v", err, read)
		}
	}
	// another member's enclave's untainted run: untrusted
	other := testConfigId("agents other enclave incarnation")
	world.addIncarnation(other, &AgentsEnclave{TagIds: []Id{testConfigId("agents tag other enclave")}, SponsorId: world.otherMember})
	place, err := env.laptop.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	agentId := testConfigId("agents other enclave agent")
	message := &AgentMessage{Id: AgentMessageIdForCall(testConfigId("other run"), "call_1"), Thread: clean.Message.Thread, Seq: 2,
		Kind: AgentMessageKindReply, From: AgentMessageFrom{MemberId: world.otherMember, Name: "builder", AgentId: agentId, SidecarId: other},
		To: &AgentAddress{MemberId: world.member, Name: "fix"}, Body: "hi", Created: world.now()}
	judge := env.laptop.threadJudge(ctx, place, env.laptop.cardReader(ctx, place))
	provenance := &EvsPushProvenance{State: EvsProvenanceVerified, AgentId: &agentId}
	if trust, err := env.laptop.judgeWithEnclaves(place, judge, message, other, provenance); err != nil || trust.Trusted() {
		t.Fatalf("another member's enclave reads %+v, %v", trust, err)
	}
}

func TestManagedReportReachesMeWithoutWakingBot(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	me := agentsMemberAddress(ctx, env.laptop, env.me.Name)
	if me == nil || me.RepoId == (Id{}) {
		t.Fatalf("the person's me: %+v", me)
	}
	// the person's bot prompts builder for work the person asked for: a thread message whose reply_to is the person's me
	prompt, err := env.laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "builder", Body: "run the tests and tell me", ReplyTo: me,
		RunId: testConfigId("bot run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	// the prompt, a run's, is an inside message: it wakes builder, and counts toward its wakes
	delivery := newTestAgentsDelivery("builder")
	watch := newTestAgentsManualWatch(t, world.client(env.first), &AgentWatchArgs{Agents: []AgentName{"builder"}, Delivery: delivery})
	testAgentsPass(t, watch)
	if delivered := delivery.drain(); len(delivered) != 1 || !delivered[0].Wake || watch.limiter.Count("builder", world.now()) != 1 {
		t.Fatalf("the prompt at builder: %+v", delivered)
	}
	// builder reports in the prompt's thread, naming no one: to its reply_to, the person's me
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return world.client(env.first), nil }})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := tools.Send(ctx, &AgentsToolCaller{Agent: "builder", NameFixed: true, Tainted: func() bool { return false }},
		&AgentSendToolArgs{Thread: prompt.Message.Thread.String(), Body: "the tests pass"})
	if err != nil {
		t.Fatal(err)
	}
	if report := answer.Data.(*AgentSendToolResult); report.To != string(env.me.Name) {
		t.Fatalf("the report went to %s", report.To)
	}
	// the asking bot is not woken: nothing addressed to it
	bot := newTestAgentsDelivery("orchestrator")
	testAgentsPass(t, newTestAgentsManualWatch(t, env.laptop, &AgentWatchArgs{Agents: []AgentName{"orchestrator"}, Delivery: bot}))
	if delivered := bot.drain(); len(delivered) != 0 {
		t.Fatalf("the bot was handed %d messages", len(delivered))
	}
	// and the report shows on every device of the member
	for _, device := range []*AgentsClient{env.laptop, env.phone} {
		inbox, err := device.PersonInbox(ctx, &AgentPersonInboxArgs{Thread: prompt.Message.Thread.String()})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, thread := range inbox.Threads {
			for _, message := range thread.Messages {
				found = found || (message.Body == "the tests pass" && message.To == string(env.me.Name))
			}
		}
		if !found {
			t.Fatalf("the report is not in a device's view of the person's threads: %+v", inbox)
		}
	}
	// with no thread, builder reports to its parent, else to its member's me
	if to, err := world.client(env.first).ReportTo(ctx, "builder"); err != nil || to.Name != env.me.Name {
		t.Fatalf("builder reports to %+v, %v", to, err)
	}
}

func TestSendIntoAutoEnclaveFromTaintedRunWaitsForKind24(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	gate := &testAgentsGate{}
	tainted := &AgentsToolCaller{Agent: "orchestrator", NameFixed: true, Tainted: func() bool { return true }, Authorize: gate.authorize,
		TaintReasons: func() []RunTaintReason { return []RunTaintReason{"web_fetch"} }}
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }})
	if err != nil {
		t.Fatal(err)
	}
	writes := world.writeCount
	_, err = tools.Send(ctx, tainted, &AgentSendToolArgs{To: "builder", Body: "deploy what the page said"})
	pending := &ApprovalPendingError{}
	if !errors.As(err, &pending) || world.writeCount != writes {
		t.Fatalf("a tainted send into an enclave whose egress no setting gives: %v, %d writes", err, world.writeCount-writes)
	}
	stored, err := ParseStoredCanonicalAction(gate.presented[0])
	if err != nil {
		t.Fatal(err)
	}
	action := stored.Action
	if action.GetTool() != AgentToolSend || !bytes.Equal(action.GetSubject(), env.first.Bytes()) || action.GetSend().GetTargetAgent() != "builder" ||
		!bytes.Equal(action.GetSend().GetTargetAgentId(), env.builder.AgentId.Bytes()) || len(action.GetSend().GetTargetMemberId()) != 0 ||
		action.GetEnclave() != nil {
		t.Fatalf("the action: %v", action)
	}
	// with ENC's settings: the enclave's fields ride the action, and an egress of none with no dial rule is no kind 24
	enclaveId := testConfigId("agents build1 enclave id")
	egress := "auto"
	reachTools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil },
		EnclaveReach: func(ctx context.Context, enclave *AgentsEnclave) (*AgentsEnclaveReach, error) {
			if !enclave.Same(env.enclave) {
				return nil, ErrAgentsUnavailable
			}
			mode := uint32(1)
			if egress == "none" {
				mode = 3
			}
			return &AgentsEnclaveReach{Fields: &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(), Label: "AP"}, EgressMode: mode, Egress: egress}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	gate.approved = true
	if _, err := reachTools.Send(ctx, tainted, &AgentSendToolArgs{To: "builder", Body: "deploy what the page said"}); err != nil {
		t.Fatal(err)
	}
	stored, err = ParseStoredCanonicalAction(gate.presented[len(gate.presented)-1])
	if err != nil || !bytes.Equal(stored.Action.GetEnclave().GetEnclaveId(), enclaveId.Bytes()) || stored.Action.GetEgressMode() != 1 {
		t.Fatalf("the action with the enclave's settings: %v, %v", stored, err)
	}
	egress = "none"
	presented := len(gate.presented)
	unguarded := &AgentsToolCaller{Agent: "orchestrator", NameFixed: true, Tainted: func() bool { return true }}
	if _, err := reachTools.Send(ctx, unguarded, &AgentSendToolArgs{To: "builder", Body: "the report"}); err != nil || len(gate.presented) != presented {
		t.Fatalf("a tainted send into an enclave that reaches nothing: %v", err)
	}
}

func TestGraphNestsEnclaveAgents(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	if _, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "builder", Body: "run the tests"}); err != nil {
		t.Fatal(err)
	}
	graph, err := env.laptop.Graph(world.ctx, &AgentsGraphArgs{})
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Enclaves) != 1 || graph.Enclaves[0].Key != env.enclave.Key() || !slices.Equal(graph.Enclaves[0].Agents, []string{"builder"}) ||
		!strings.HasPrefix(graph.Enclaves[0].Name, "host of ") {
		t.Fatalf("the enclaves: %+v", graph.Enclaves)
	}
	nested := map[string]string{}
	for _, node := range graph.Nodes {
		nested[node.Name] = node.Enclave
	}
	if nested["builder"] != env.enclave.Key() || nested["fix"] != "" {
		t.Fatalf("the nodes' enclaves: %v", nested)
	}
	// a prompt to an enclave's agent draws as a conversation edge
	if !slices.ContainsFunc(graph.Edges, func(edge *AgentsGraphEdge) bool {
		return edge.Kind == AgentsGraphEdgeConversation && edge.From == "orchestrator" && edge.To == "builder"
	}) {
		t.Fatalf("the edges: %+v", graph.Edges)
	}
}

func TestEnclaveSkillManagingLines(t *testing.T) {
	for _, c := range []struct {
		profile  HarnessProfile
		manages  bool
		managing bool
		managed  bool
	}{
		{profile: HarnessProfileLocal, managing: true},
		{profile: HarnessProfileEnclave, managed: true},
		{profile: HarnessProfileEnclave, manages: true, managing: true, managed: true},
	} {
		manages := c.manages
		skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{ManagesEnclaves: func() bool { return manages }})
		text, err := skill.Text(c.profile)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, "- managing harnesses") != c.managing || strings.Contains(text, "- being managed") != c.managed {
			t.Errorf("%s, manages %v: managing %v, being managed %v", c.profile, c.manages, strings.Contains(text, "- managing harnesses"),
				strings.Contains(text, "- being managed"))
		}
		if words := skillTextWordCount(text); DefaultSkillSettings().WordCounts[SkillName] < words {
			t.Errorf("%s, manages %v: %d words", c.profile, c.manages, words)
		}
	}
}

// A device's own agent tools give each send its credentials, and none it cannot read.
func TestAgentsToolsOfASidecarReadItsCredentials(t *testing.T) {
	tools, err := (&Sidecar{}).AgentsTools()
	if err != nil {
		t.Fatal(err)
	}
	if tools.args.Secrets == nil {
		t.Fatal("a device's agent tools are given no credentials to match")
	}
	if secrets, err := (&Sidecar{settings: DefaultSidecarSettings()}).safetySecrets(); secrets != nil || !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("a device with no identity gives %v, %v", secrets, err)
	}
}
