//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// A chat that begins while the store gives no answer (DESIGN-COMPUTE 7.10, 20.5): its agent works at once and gets its card once the store
// answers.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

const testLateCardModel = "local-test-off"

// The member's agents repo behind the device's link.
type testCutAgentsRepo struct {
	AgentsRepoAccess
	link *testLateCardApp
}

func (self *testCutAgentsRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if err := self.link.reach(); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

func (self *testCutAgentsRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if err := self.link.reach(); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.ReadHead(ctx, args, out)
}

func (self *testCutAgentsRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if err := self.link.reach(); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.WritePaths(ctx, args)
}

func (self *testCutAgentsRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if err := self.link.reach(); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

// A device whose link to the store, for its sessions' claims and its agents' cards, is in the test's hands, and the member's phone.
type testLateCardApp struct {
	*testOfflineSession
	cards     *testAgentCardsWorld
	laptop    *AgentsClient
	phone     *AgentsClient
	world     *harnessTestWorld
	openRuns  *harnessStoreOpenRuns
	runReader HarnessRunReader
	isCut     atomic.Bool
	isRemoved atomic.Bool
	// how often the agents' repo was asked
	askCount atomic.Int64
}

func newTestLateCardApp(t *testing.T) *testLateCardApp {
	t.Helper()
	local := testInferRemoteEntry(computeLocalProvider, "test", ComputeLabelLocal, InferEffortOff)
	local.Kind, local.Remote, local.Local = InferCatalogKindLocal, nil, &InferLocalModel{}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), local)
	app := &testLateCardApp{testOfflineSession: newTestOfflineSession(t, NewId()), cards: newTestAgentCardsWorld(t), openRuns: newHarnessTestStoreOpenRuns(t)}
	app.cards.timers = app.clock
	app.laptop, app.phone = app.cards.client(app.cards.laptop), app.cards.client(app.cards.phone)
	repo := app.laptop.args.Repo
	app.laptop.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testCutAgentsRepo{AgentsRepoAccess: repo(repoId), link: app}
	}
	// the member's agents repo stands
	if _, err := app.phone.Register(t.Context(), &AgentRegisterArgs{Name: "other", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	app.world = newHarnessTestWorld(t, router, nil, nil)
	app.runReader = &harnessTestRunReader{journal: app.world.journal}
	return app
}

func (self *testLateCardApp) reach() error {
	self.askCount.Add(1)
	if self.isCut.Load() {
		return errTestNoRoute
	}
	return nil
}

func (self *testLateCardApp) cut() {
	self.isCut.Store(true)
	self.link.set(testLinkFails(errTestNoRoute))
}

func (self *testLateCardApp) back() {
	self.isCut.Store(false)
	self.link.set(nil)
}

// The app's Harness, over what its last life left on the device.
func (self *testLateCardApp) start(t *testing.T) *Harness {
	t.Helper()
	harness, err := NewHarness(&HarnessArgs{
		Router: self.world.router, Journal: self.world.journal, Runs: self.world.runs, RunBudgets: self.world.runBudgets, Clock: self.clock,
		Skill: NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: func() (*AgentsClient, error) { return self.laptop, nil }, Harness: "ur-harness test"}),
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: self.openRuns, RunReader: self.runReader,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	harness.reviewSettings = harnessTestSingleWorkerSettings
	harness.sessionClaims = self.first
	return harness
}

// Starts a chat while the link is cut, whose claim the store then knows how to take.
func (self *testLateCardApp) open(t *testing.T, harness *Harness, name string) *harnessAgent {
	t.Helper()
	opened, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: name, Model: testLateCardModel})
	if err != nil {
		t.Fatal(err)
	}
	agent := opened.(*harnessAgent)
	self.writer.server.know(sessionClaimPath(agent.run.Id()))
	return agent
}

func (self *testLateCardApp) prompt(t *testing.T, agent *harnessAgent, text string) {
	t.Helper()
	before := len(self.world.router.made())
	self.world.router.script(harnessTextCall("Here."))
	if reason, _ := testPromptEnd(t, agent, text); reason != HarnessStopEnded || len(self.world.router.made()) != before+1 {
		t.Fatalf("the prompt ended with %q after %d model calls", reason, len(self.world.router.made())-before)
	}
}

// The process ends: nothing is given up, and its register and journal stay.
func (self *testLateCardApp) kill(t *testing.T, agent *harnessAgent) {
	t.Helper()
	agent.lease.cancel()
	evsTestAwait(t, "the end of the process", agent.isClosed)
	agent.waitWorkClosed()
	agent.lease.release()
}

func (self *testLateCardApp) recorded(t *testing.T) []*harnessOpenRun {
	t.Helper()
	runs, err := self.openRuns.List()
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

// How often a card was made at name.
func (self *testLateCardApp) cardCount(name AgentName) int {
	repo := self.cards.agentsRepo()
	self.cards.stateLock.Lock()
	defer self.cards.stateLock.Unlock()
	count := 0
	for _, version := range repo.paths[AgentCardPath(name)] {
		if version.created {
			count += 1
		}
	}
	return count
}

func (self *testLateCardApp) awaitCard(t *testing.T, agent *harnessAgent) {
	t.Helper()
	self.await(t, "the claim", agent.lease, agent.lease.live)
	evsTestAwait(t, "the card", func() bool {
		runs := self.recorded(t)
		return !agent.lease.lateCard().isOpen() && len(runs) == 1 && runs[0].StatusCardId == agent.cardId()
	})
}

// The chat's agent as the phone sees it: made once, of this device's keeping.
func (self *testLateCardApp) wantCard(t *testing.T, agent *harnessAgent, name AgentName) {
	t.Helper()
	if t.Failed() {
		t.FailNow()
	}
	view, err := self.phone.Card(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if view.Card == nil || view.Card.AgentId != agent.cardId() || view.Card.SidecarId != self.cards.laptop || agent.Name() != string(name) ||
		*agent.run.billedAgentId() != agent.cardId() || self.cardCount(name) != 1 {
		t.Fatalf("the card of %s made %d times: %+v", agent.Name(), self.cardCount(name), view.Card)
	}
}

// The chat answers at once. What needs the card waits or says so, and the card comes with the store, once.
func TestLateCardChatBeginsWithoutTheStore(t *testing.T) {
	app := newTestLateCardApp(t)
	harness := app.start(t)
	app.cut()
	agent := app.open(t, harness, "fix")
	app.prompt(t, agent, "Hello.")

	runs := app.recorded(t)
	if agent.Name() != "fix" || agent.cardId() != (Id{}) || len(runs) != 1 || runs[0].StatusCardId != (Id{}) || runs[0].BillingAgentId == nil {
		t.Fatalf("%s has the card %s, and its record says %+v", agent.Name(), agent.cardId(), runs)
	}
	if states := harness.AgentStates(t.Context()); len(states) != 1 || states[0].Run != agent.run.Id().String() {
		t.Fatalf("the device lists %+v", states)
	}
	if agent.takesInbox() || agent.lease.admitsAction(t.Context()) || agent.sessionAtRest() {
		t.Fatal("an agent without a card gets messages, acts outward, or gives its session up")
	}
	if _, err := harness.childOffer(t.Context(), agent, &HarnessLaunchSpec{Name: "helper"}); !errors.Is(err, ErrAgentCardPending) {
		t.Fatal("a child on another device:", err)
	}
	tools := &AgentsTools{}
	if _, err := tools.agent(t.Context(), app.laptop, &AgentsToolCaller{Agent: "fix", awaitsCard: agent.run.awaitsCard()}); !errors.Is(err, ErrAgentCardPending) {
		t.Fatal("a message to another agent:", err)
	}

	app.back()
	app.awaitCard(t, agent)
	app.wantCard(t, agent, "fix")
	if !agent.takesInbox() || !agent.lease.admitsAction(t.Context()) || agent.run.awaitsCard() {
		t.Fatal("the agent has its card, and something still waits for it")
	}
	app.prompt(t, agent, "And now?")
}

// The app is killed before its device was back, or between the card and its note on the device: the next one goes on with the agent, and
// there is one card.
func TestLateCardChatAfterAKill(t *testing.T) {
	for name, isWritten := range map[string]bool{"before the card": false, "as the card was written": true} {
		func() {
			t.Log(name)
			app := newTestLateCardApp(t)
			first := app.start(t)
			app.cut()
			agent := app.open(t, first, "fix")
			app.prompt(t, agent, "Hello.")
			billed := *agent.run.billedAgentId()
			app.kill(t, agent)
			if isWritten {
				app.isCut.Store(false)
				if _, err := app.laptop.Register(t.Context(), &AgentRegisterArgs{Name: "fix", Harness: "ur-harness test", Model: testLateCardModel}); err != nil {
					t.Fatal(err)
				}
				app.isCut.Store(true)
			}
			if runs := app.recorded(t); len(runs) != 1 || runs[0].StatusCardId != (Id{}) {
				t.Fatalf("the kill left %+v", runs)
			}

			opened, err := app.start(t).Reopen(t.Context())
			if err != nil || len(opened) != 1 {
				t.Fatalf("%d agents, %v", len(opened), err)
			}
			next := opened[0].(*harnessAgent)
			if next.id != agent.id || next.run.Id() != agent.run.Id() || !next.lease.lateCard().isOpen() || *next.run.billedAgentId() != billed {
				t.Fatal("the next start has another agent, or takes it for one with a card")
			}
			app.back()
			app.awaitCard(t, next)
			app.wantCard(t, next, "fix")
			if next.cardId() != billed {
				t.Fatal("the agent's charges went by another agent")
			}
			app.prompt(t, next, "And now?")
		}()
	}
}

// Another device gave the name away meanwhile: the agent gets the next one, on its record too, and its model hears it once.
func TestLateCardNameTakenMeanwhile(t *testing.T) {
	app := newTestLateCardApp(t)
	harness := app.start(t)
	app.cut()
	agent := app.open(t, harness, "fix")
	app.prompt(t, agent, "Hello.")
	if _, err := app.phone.Register(t.Context(), &AgentRegisterArgs{Name: "fix", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	app.back()
	app.awaitCard(t, agent)
	app.wantCard(t, agent, "fix-2")
	if runs := app.recorded(t); runs[0].Name != "fix-2" {
		t.Fatalf("the record names it %s", runs[0].Name)
	}
	if view, err := app.phone.Card(t.Context(), "fix"); err != nil || view.Card.SidecarId != app.cards.phone {
		t.Fatal("the other agent lost its card:", err)
	}
	told := func() int {
		requests := app.world.router.made()
		encoded, err := json.Marshal(requests[len(requests)-1].Messages)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(encoded), "Other agents know you as fix-2")
	}
	for range 2 {
		app.prompt(t, agent, "Who are you?")
		if count := told(); count != 1 {
			t.Fatalf("the model reads %d times of its name", count)
		}
	}
}

// Two chats that were given no name and begin without the store have a name each (COMPUTE 20.5), as they would with it. The card of one
// comes under the name that it works under, or, where another device's agent got that, under none that an agent here has.
func TestLateCardUnnamedChatsHaveNamesOfTheirOwn(t *testing.T) {
	app := newTestLateCardApp(t)
	harness := app.start(t)
	app.cut()
	first, second := app.open(t, harness, ""), app.open(t, harness, "")
	if first.Name() != "agent" || second.Name() != "agent-2" || !first.run.awaitsCard() || !second.run.awaitsCard() {
		t.Fatalf("the two begin as %s and %s", first.Name(), second.Name())
	}
	take := harness.takeLate(first, t)
	for _, c := range []struct {
		name AgentName
		want bool
	}{{name: "agent", want: true}, {name: "agent-2"}, {name: "agent-3", want: true}} {
		if took := take(c.name); took != c.want {
			t.Errorf("the first one's card may have the name %s: %t", c.name, took)
		}
	}
	harness.leaveName(t)
	if names := len(harness.heldNames); names != 0 {
		t.Errorf("%d names are held after the starts", names)
	}
}

// The network doesn't take the agent: the session ends and says why, the device keeps what was said, and nothing more is asked of the model.
func TestLateCardRefusedLater(t *testing.T) {
	for _, c := range []struct {
		name   string
		refuse func(app *testLateCardApp, agent *harnessAgent)
		want   error
	}{
		{name: "the device may not write there", want: ErrAgentCardRefused, refuse: func(app *testLateCardApp, agent *harnessAgent) {
			refusal := &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
			app.cards.nextWriteErrs = slices.Repeat([]error{refusal}, 8)
		}},
		{name: "the network has no agents", want: ErrAgentReposOff, refuse: func(app *testLateCardApp, agent *harnessAgent) {
			app.cards.featureOn = false
		}},
		{name: "the person ended the agent here", want: errAgentCardEnded, refuse: func(app *testLateCardApp, agent *harnessAgent) {
			app.cards.revoked[*agent.run.billedAgentId()] = true
		}},
		{name: "the device was removed", want: errAgentCardDeviceLeft, refuse: func(app *testLateCardApp, agent *harnessAgent) {
			app.isRemoved.Store(true)
		}},
	} {
		func() {
			t.Log(c.name)
			app := newTestLateCardApp(t)
			vault, err := app.first.open()
			if err != nil {
				t.Fatal(err)
			}
			vault.admitted = func(bool) bool { return !app.isRemoved.Load() }
			app.first.isRevoked = func(deviceId Id) bool { return deviceId == vault.device && app.isRemoved.Load() }
			harness := app.start(t)
			app.cut()
			agent := app.open(t, harness, "fix")
			app.prompt(t, agent, "Hello.")
			log := harnessCollect(t, agent)
			func() {
				app.cards.stateLock.Lock()
				defer app.cards.stateLock.Unlock()
				c.refuse(app, agent)
			}()
			made := len(app.world.router.made())
			app.back()
			app.await(t, "the end of the session", agent.lease, agent.isClosed)
			agent.waitWorkClosed()
			events := log.until(t, HarnessEventAgentSettled)
			last, message := events[len(events)-1], ""
			last.Decode("errorMessage", &message)
			if harnessStopReason(last) != HarnessStopAgentRefused || !strings.Contains(message, ErrAgentCardRefused.Error()) {
				t.Fatalf("the session ended with %q, %q", harnessStopReason(last), message)
			}
			if refused := agent.lease.lateCard().refusal(); !errors.Is(refused, ErrAgentCardRefused) || !errors.Is(refused, c.want) {
				t.Fatal(refused)
			}
			if err := agent.Prompt(t.Context(), "Go on.", nil); err == nil || len(app.world.router.made()) != made {
				t.Fatal("the session goes on")
			}
			evsTestAwait(t, "the end of the run", func() bool { return len(app.recorded(t)) == 0 })
			if nodes, err := app.runReader.Nodes(t.Context(), agent.run.Id()); err != nil || !slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
				message := node.Entry.Message()
				return message != nil && message.Role() == HarnessPiRoleUser && strings.Contains(message.Text(), "Hello.")
			}) {
				t.Fatal("the transcript isn't there:", err)
			}
			if app.cardCount("fix") != 0 {
				t.Fatal("a card stands")
			}
		}()
	}
}

// An answer that is neither the card nor its refusal stops a step and leaves the session open. The next step asks again.
func TestLateCardUnconfirmed(t *testing.T) {
	app := newTestLateCardApp(t)
	harness := app.start(t)
	app.cut()
	agent := app.open(t, harness, "fix")
	app.prompt(t, agent, "Hello.")
	func() {
		app.cards.stateLock.Lock()
		defer app.cards.stateLock.Unlock()
		app.cards.nextWriteErrs = slices.Repeat([]error{&EvsError{Status: http.StatusServiceUnavailable}}, 2)
	}()
	app.back()
	app.await(t, "the claim", agent.lease, agent.lease.live)
	evsTestAwait(t, "the store's answer", func() bool {
		late := agent.lease.lateCard()
		late.stateLock.Lock()
		defer late.stateLock.Unlock()
		return late.unconfirmed != nil
	})
	made := len(app.world.router.made())
	if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopSessionUnconfirmed || len(app.world.router.made()) != made {
		t.Fatalf("the prompt ended with %q after %d model calls", reason, len(app.world.router.made())-made)
	}
	app.prompt(t, agent, "Again.")
	app.awaitCard(t, agent)
	app.wantCard(t, agent, "fix")
}

// Only silence lets an agent begin without its card, only on a model of the device, and a device that knows that it is offline asks nothing.
func TestLateCardOnlySilenceAndOnlyThisDevicesModel(t *testing.T) {
	app := newTestLateCardApp(t)
	harness := app.start(t)
	lease := app.own(t)
	register := func(mayWait bool) (string, error) {
		return harness.registerAgent(t.Context(), lease, nil, &HarnessAgentRegistration{AgentId: NewId(), RunId: app.runId, Name: "fix", Model: testLateCardModel}, mayWait)
	}
	refusal := &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
	app.cards.nextWriteErrs = []error{refusal}
	if _, err := register(true); !errors.Is(err, refusal) || lease.lateCard() != nil {
		t.Fatal("a refusal:", err)
	}
	app.isCut.Store(true)
	if _, err := register(false); !storeDidNotAnswer(err) || lease.lateCard() != nil {
		t.Fatal("a remote model without the store:", err)
	}
	if name, err := register(true); err != nil || name != "fix" || !lease.lateCard().isOpen() {
		t.Fatal("silence:", name, err)
	}

	app.cut()
	app.await(t, "the end of the claim's proof", lease, lease.isOffline)
	asked := app.askCount.Load()
	if _, err := register(true); err != nil || app.askCount.Load() != asked {
		t.Fatalf("offline, the store was asked %d times: %v", app.askCount.Load()-asked, err)
	}
	if _, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "far", Model: harnessTestModel}); err == nil || len(harness.Agents()) != 0 || len(app.recorded(t)) != 0 {
		t.Fatal("a chat with a remote model began without the store:", err)
	}
}

// A call that leaves the device, of a chat whose agent has no card, is refused before its key, its plan or its price is looked at.
func TestLateCardRefusesARemoteCall(t *testing.T) {
	checker := &inferSourceChecker{}
	for _, kind := range []InferCatalogKind{InferCatalogKindTee, InferCatalogKindDirect, InferCatalogKindPlan, InferCatalogKindKey} {
		err := checker.check(t.Context(), &InferCall{Name: "far", Entry: &InferCatalogEntry{Kind: kind}, Request: &InferRequest{awaitsCard: true}}, true)
		var refused *InferError
		if !errors.As(err, &refused) || refused.Code != InferErrorModelRefused || refused.Reason != InferRefusedRuleConnection {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

type testUnreadRuns struct {
	HarnessRunReader
	isUnread atomic.Bool
}

func (self *testUnreadRuns) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	if self.isUnread.Load() {
		return nil, errTestNoRoute
	}
	return self.HarnessRunReader.Nodes(ctx, runId)
}

// Started again without a network, the device can't read the session back: it is listed as one that waits, and opens by itself.
func TestLateCardSessionWaitsToReopen(t *testing.T) {
	app := newTestLateCardApp(t)
	reader := &testUnreadRuns{HarnessRunReader: app.runReader}
	app.runReader = reader
	first := app.start(t)
	app.cut()
	agent := app.open(t, first, "fix")
	app.prompt(t, agent, "Hello.")
	app.kill(t, agent)

	reader.isUnread.Store(true)
	harness := app.start(t)
	if opened, err := harness.Reopen(t.Context()); !errors.Is(err, ErrHarnessReopenUnread) || len(opened) != 0 {
		t.Fatalf("%d agents, %v", len(opened), err)
	}
	waiting := harness.WaitingRuns()
	if len(waiting) != 1 || waiting[0].Run != agent.run.Id().String() || waiting[0].Agent != agent.id.String() || waiting[0].Name != "fix" || waiting[0].Session != "" {
		t.Fatalf("the device lists %+v", waiting)
	}
	reader.isUnread.Store(false)
	app.back()
	testAwaitSteps(t, "the session", app.clock, app.first.settings.SessionClaimAskAgainAfter, func() bool { return len(harness.Agents()) == 1 })
	if waiting := harness.WaitingRuns(); len(waiting) != 0 {
		t.Fatalf("still listed as waiting: %+v", waiting)
	}
}

// A session that opens again stops waiting with the same step that lists it as open, not a moment later.
func TestReopenedSessionWaitsNoMoreOnceItIsOpen(t *testing.T) {
	app := newTestLateCardApp(t)
	harness := app.start(t)
	app.cut()
	agent := app.open(t, harness, "fix")
	harness.stateLock.Lock()
	delete(harness.agents, agent.id)
	harness.stateLock.Unlock()
	harness.runsWait([]*harnessOpenRun{{RunId: agent.run.Id(), AgentId: agent.id, Name: "fix"}})
	if open, waiting := harness.Agents(), harness.WaitingRuns(); len(open) != 0 || len(waiting) != 1 {
		t.Fatalf("%d sessions open and %d waiting before", len(open), len(waiting))
	}
	if err := harness.publishSessionAgent(agent); err != nil {
		t.Fatal(err)
	}
	if open, waiting := harness.Agents(), harness.WaitingRuns(); len(open) != 1 || len(waiting) != 0 {
		t.Fatalf("%d sessions open and %d waiting", len(open), len(waiting))
	}
}
