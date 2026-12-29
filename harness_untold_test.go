//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// A chat that began without a network goes on without one after its app was killed, as long as the store was told nothing of it
// (harness_untold.go, record_untold.go). What the device reads back of it is in session_untold_test.go.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
)

// The runs' nodes: from the vault only with a network, and from the device while the store was told nothing of the run.
type testUntoldReader struct {
	HarnessRunReader
	app    *testUntoldApp
	untold *recordUntoldRuns
}

func (self *testUntoldReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	if self.app.isCut.Load() {
		return nil, errTestNoRoute
	}
	return self.HarnessRunReader.Nodes(ctx, runId)
}

func (self *testUntoldReader) untoldRun(ctx context.Context, runId Id) (run *harnessUntoldRun, err error) {
	isUntold, err := self.untold.read(runId, func() error {
		nodes, err := self.HarnessRunReader.Nodes(ctx, runId)
		run = &harnessUntoldRun{nodes: nodes, recorded: &harnessRecordedRun{}}
		return err
	})
	if self.app.afterRead != nil {
		self.app.afterRead()
	}
	if err != nil || !isUntold {
		return nil, err
	}
	return run, nil
}

// testLateCardApp over a device that notes which runs the store was told nothing of.
type testUntoldApp struct {
	*testLateCardApp
	store SidecarStore
	// the notes as the process at work has them
	untold *recordUntoldRuns
	// right after a run was read back from the device
	afterRead func()
}

func newTestUntoldApp(t *testing.T) *testUntoldApp {
	t.Helper()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store, err := instance.Store(&testNetworkId).Directory("record", "record")
	if err != nil {
		t.Fatal(err)
	}
	return &testUntoldApp{testLateCardApp: newTestLateCardApp(t), store: store}
}

// The app's next process.
func (self *testUntoldApp) start(t *testing.T) *Harness {
	t.Helper()
	last, err := self.first.open()
	if err != nil {
		t.Fatal(err)
	}
	vault := *last
	self.untold = &recordUntoldRuns{chain: NewRecordChainStore(self.store, vault.device)}
	vault.untold = self.untold
	self.first.open = func() (*sessionClaimVault, error) { return &vault, nil }
	self.runReader = &testUntoldReader{HarnessRunReader: &harnessTestRunReader{journal: self.world.journal}, app: self, untold: self.untold}
	return self.testLateCardApp.start(t)
}

// A chat that begins without a network, with a prompt and its answer.
func (self *testUntoldApp) begin(t *testing.T) *harnessAgent {
	t.Helper()
	harness := self.start(t)
	self.cut()
	agent := self.open(t, harness, "fix")
	self.prompt(t, agent, "Hello.")
	if !agent.lease.isUntold() || self.noteCount(t) != 1 {
		t.Fatal("the device doesn't know that the store was told nothing")
	}
	return agent
}

func (self *testUntoldApp) noteCount(t *testing.T) int {
	t.Helper()
	notes, err := self.store.List(recordUntoldDirectory + "/")
	if err != nil {
		t.Fatal(err)
	}
	return len(notes)
}

// The app starts again without a network, and its one chat waits.
func (self *testUntoldApp) waits(t *testing.T, runId Id) *Harness {
	t.Helper()
	harness := self.start(t)
	opened, err := harness.Reopen(t.Context())
	if err == nil || !harnessReopensLater(err) || len(opened) != 0 {
		t.Fatalf("%d agents, %v", len(opened), err)
	}
	if waiting := harness.WaitingRuns(); len(waiting) != 1 || waiting[0].Run != runId.String() {
		t.Fatalf("the device lists %+v", waiting)
	}
	return harness
}

// The same agent with its whole conversation answers at once, after one kill and after another, and has one claim and one card once the
// network is back.
func TestUntoldChatGoesOnOfflineAfterAKill(t *testing.T) {
	app := newTestUntoldApp(t)
	agent := app.begin(t)
	billed := *agent.run.billedAgentId()
	said := []string{"Hello."}
	for _, text := range []string{"And now?", "And after that?"} {
		app.kill(t, agent)
		opened, err := app.start(t).Reopen(t.Context())
		if err != nil || len(opened) != 1 {
			t.Fatalf("%d agents, %v", len(opened), err)
		}
		next := opened[0].(*harnessAgent)
		if next.id != agent.id || next.run.Id() != agent.run.Id() || next.Name() != "fix" || !next.lease.lateCard().isOpen() || *next.run.billedAgentId() != billed {
			t.Fatal("the next start has another agent, or takes it for one with a card")
		}
		app.prompt(t, next, text)
		said = append(said, text)
		requests := app.world.router.made()
		encoded, err := json.Marshal(requests[len(requests)-1].Messages)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range said {
			if !strings.Contains(string(encoded), text) {
				t.Errorf("the model doesn't read %q", text)
			}
		}
		if !next.lease.isUntold() {
			t.Fatal("the note is gone with nothing sent")
		}
		agent = next
	}

	app.back()
	app.awaitCard(t, agent)
	app.wantCard(t, agent, "fix")
	if agent.cardId() != billed || app.noteCount(t) != 0 {
		t.Fatal("the agent's charges went by another agent, or its note stayed")
	}
	vault, _ := app.second.open()
	if claim, _, err := vault.read(t.Context(), agent.run.Id(), app.second.settings); err != nil || claim == nil || *claim != agent.lease.claim {
		t.Fatalf("the store has the claim %+v, %v", claim, err)
	}
	app.prompt(t, agent, "And with a network?")
}

// Once anything of the chat may have reached the store it waits after a kill, as any other, and opens once the store answers.
func TestUntoldChatWaitsOnceTheStoreMayKnowOfIt(t *testing.T) {
	for _, c := range []struct {
		name      string
		asksClaim bool
		tell      func(app *testUntoldApp, agent *harnessAgent)
	}{
		{name: "its claim was asked for, and the answer was lost", asksClaim: true, tell: func(app *testUntoldApp, agent *harnessAgent) {
			app.link.set(func(request *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(request.URL.Path, "/push") {
					return nil, nil
				}
				response, err := app.link.RoundTripper.RoundTrip(request)
				if err != nil || response.StatusCode != http.StatusOK {
					return response, err
				}
				response.Body.Close()
				return nil, &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
			})
			app.await(t, "the request", agent.lease, func() bool { return !agent.lease.isUntold() })
			app.cut()
		}},
		{name: "an entry of it was sent", tell: func(app *testUntoldApp, agent *harnessAgent) {
			if err := app.untold.tell(agent.run.Id()); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		func() {
			t.Log(c.name)
			app := newTestUntoldApp(t)
			agent := app.begin(t)
			c.tell(app, agent)
			app.kill(t, agent)
			calls := len(app.world.router.made())
			harness := app.waits(t, agent.run.Id())
			if len(app.world.router.made()) != calls || app.noteCount(t) != 0 {
				t.Fatal("the chat went on")
			}
			if c.asksClaim {
				// from here it is a killed session as any other (harness_session_moved_test.go)
				return
			}
			app.back()
			testAwaitSteps(t, "the session", app.clock, app.first.settings.SessionClaimAskAgainAfter, func() bool { return len(harness.Agents()) == 1 })
			next := harness.Agents()[0].(*harnessAgent)
			if next.run.Id() != agent.run.Id() || next.lease.isUntold() {
				t.Fatal("another chat opened, or the device forgot that the store knows of it")
			}
		}()
	}
}

// What is sent between the reading and the look at the claim leaves the chat waiting too.
func TestUntoldChatToldAsItIsReadBackWaits(t *testing.T) {
	app := newTestUntoldApp(t)
	agent := app.begin(t)
	app.kill(t, agent)
	app.afterRead = func() {
		if err := app.untold.tell(agent.run.Id()); err != nil {
			t.Error(err)
		}
	}
	app.waits(t, agent.run.Id())
}

// Nothing of a run is sent while the device reads it back.
func TestUntoldRunIsToldAfterItWasRead(t *testing.T) {
	app := newTestUntoldApp(t)
	app.start(t)
	runId, otherId := NewId(), NewId()
	if err := app.untold.note(runId); err != nil {
		t.Fatal(err)
	}
	told := make(chan error, 1)
	isUntold, err := app.untold.read(runId, func() error {
		go func() { told <- app.untold.tell(runId) }()
		if app.untold.lock.TryLock() {
			app.untold.lock.Unlock()
			t.Error("the run can be told while it is read")
		}
		if app.noteCount(t) != 1 {
			t.Error("the note is gone while the run is read")
		}
		return nil
	})
	if !isUntold || err != nil {
		t.Fatal("not read:", err)
	}
	if err := <-told; err != nil || app.noteCount(t) != 0 {
		t.Fatal("not told:", err)
	}
	for _, runId := range []Id{runId, otherId} {
		if isUntold, err := app.untold.read(runId, func() error { t.Error("read"); return nil }); isUntold || err != nil {
			t.Fatalf("a run of which the store may know: %t, %v", isUntold, err)
		}
	}
}

// A helper goes on with the agent that leads it: not without it, and not once the store may know of that one's chat.
func TestUntoldHelperGoesOnWithItsLeader(t *testing.T) {
	app := newTestUntoldApp(t)
	first := app.begin(t)
	helperRunId := NewId()
	if err := app.untold.note(helperRunId); err != nil {
		t.Fatal(err)
	}
	app.kill(t, first)
	harness := app.start(t)
	leaderId := first.id
	helper := &harnessOpenRun{RunId: helperRunId, AgentId: NewId(), Parent: &leaderId}
	goesOn := func() bool {
		run, err := harness.untoldRun(t.Context(), helper, true)
		if err != nil {
			t.Fatal(err)
		}
		return run != nil
	}
	if goesOn() {
		t.Fatal("without its leader")
	}
	if opened, err := harness.Reopen(t.Context()); err != nil || len(opened) != 1 {
		t.Fatalf("%d agents, %v", len(opened), err)
	}
	if !goesOn() {
		t.Fatal("not with its leader")
	}
	if run, err := harness.untoldRun(t.Context(), helper, false); run != nil || err != nil {
		t.Fatal("a run that isn't the person's own goes on without its claim:", err)
	}
	if err := app.untold.tell(first.run.Id()); err != nil {
		t.Fatal(err)
	}
	if goesOn() {
		t.Fatal("the store may know of the leader's chat")
	}
}

type testRefusingSkill struct {
	HarnessSkill
}

func (self *testRefusingSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	return "", errors.New("refused")
}

// A chat that didn't start and one that is over leave no note, and one that began with an answer never had one.
func TestUntoldNotesAreOfOpenChatsAlone(t *testing.T) {
	app := newTestUntoldApp(t)
	agent := app.begin(t)
	agent.Close()
	evsTestAwait(t, "the end of the chat", func() bool { return app.noteCount(t) == 0 })

	harness := app.start(t)
	harness.skill = &testRefusingSkill{HarnessSkill: harness.skill}
	if _, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "other", Model: testLateCardModel}); err == nil {
		t.Fatal("the chat began")
	}
	if app.noteCount(t) != 0 {
		t.Fatal("a chat that didn't start left its note")
	}

	online := newTestOfflineSession(t, NewId())
	vault, _ := online.first.open()
	vault.untold = &recordUntoldRuns{chain: NewRecordChainStore(app.store, vault.device)}
	if lease := online.own(t); !lease.live() || lease.isUntold() || app.noteCount(t) != 0 {
		t.Fatal("a chat with its claim has a note")
	}
}

// What the person approved in such a chat counts after a restart, once, and an act of which nobody knows how it ended isn't tried again.
func TestUntoldChatActsOnWhatWasApproved(t *testing.T) {
	for _, isUntold := range []bool{true, false} {
		t.Log(map[bool]string{true: "the store was told nothing", false: "the store may know of it"}[isUntold])
		world := newTestApprovedHere(t)
		instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
		store, err := instance.Store(&testNetworkId).Directory("record", "record")
		if err != nil {
			t.Fatal(err)
		}
		vault := world.agent.lease.vault
		vault.untold = &recordUntoldRuns{chain: NewRecordChainStore(store, vault.device)}
		world.away()
		if isUntold {
			if err := vault.untold.note(world.agent.run.Id()); err != nil {
				t.Fatal(err)
			}
		}
		view, request := world.send("a@example.com")
		if inbox := world.approval.inbox; inbox.approvedIn(view.ApprovalId, world.agent.run.Id()) {
			t.Fatal("approved by nobody")
		}
		if isUntold {
			world.world.router.script(harnessTextCall("Sent."))
		}
		// a process that is gone took this decision: no process knows any more that it was given while the store was silent
		if _, err := world.approval.inbox.Receive(t.Context(), world.approval.approveOn(request, true, 1)); err != nil {
			t.Fatal(err)
		}
		if !isUntold {
			world.waitsForTheClaim(view.CallId)
			if runs, _ := world.approval.effect.counts(); runs != 0 {
				t.Fatal("it ran without the claim")
			}
			continue
		}
		world.ended(HarnessParkedRan, 1)
		if world.agent.run.actsAway(view.ApprovalId) {
			t.Fatal("the approval counts once more")
		}
	}
}

// The approval has to be the run's own and to stand.
func TestUntoldChatCountsOnlyItsOwnStandingApproval(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("a@example.com")
	request := world.approved(stored)
	runId := Id(request.Request.GetRunId())
	if !world.inbox.approvedIn(request.ApprovalId(), runId) {
		t.Fatal("the run's own approval")
	}
	if world.inbox.approvedIn(request.ApprovalId(), NewId()) || world.inbox.approvedIn(NewId(), runId) {
		t.Fatal("another run's approval, or none")
	}
	world.effect.setAnswer(errors.New("the connection ended"))
	if err := world.gate.Authorize(t.Context(), world.action(stored), nil); err != nil {
		t.Fatal(err)
	}
	if world.inbox.approvedIn(request.ApprovalId(), runId) {
		t.Fatal("an act that may have been done counts as one still to do")
	}
}
