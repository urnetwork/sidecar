//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// An app that was killed with a run open starts again (DESIGN-COMPUTE 7.10, 24.7): it asks who has the session before it does anything, and a
// run whose session went on on another device ends without a call of its model or a tool.

package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

// A device whose app was killed while a tool of its run was at work, and another device of the person.
type testKilledApp struct {
	*testOfflineSession
	world    *harnessTestWorld
	registry *harnessTestOpenRuns
	tools    map[string]*HarnessToolSpec
	agentId  Id
	// how often the tool began, on either life of the app
	began chan struct{}
}

func newTestKilledApp(t *testing.T) *testKilledApp {
	t.Helper()
	began := make(chan struct{}, 16)
	spec := harnessLoopTool("work", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		began <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	tools := map[string]*HarnessToolSpec{spec.Name: spec}
	registry := newHarnessTestOpenRuns()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: registry})
	agent := world.agent(t, &HarnessAgentSpec{Name: "registered"})
	world.router.script(harnessToolsCall([3]string{"call_1", spec.Name, "{}"}))
	if err := agent.Prompt(t.Context(), "Work on it.", nil); err != nil {
		t.Fatal(err)
	}
	<-began
	session := newTestOfflineSession(t, agent.Run().Id())
	session.die(t)
	return &testKilledApp{testOfflineSession: session, world: world, registry: registry, tools: tools, agentId: agent.Id(), began: began}
}

// The process that had the session ends: nothing is given up, and nobody in it has the run any more.
func (self *testOfflineSession) die(t *testing.T) {
	t.Helper()
	lease := self.own(t)
	lease.cancel()
	<-lease.done
	self.first.finish(lease)
}

// The app starts again over the register and the journal of its last life.
func (self *testKilledApp) start(t *testing.T) (*Harness, []HarnessAgent, error) {
	t.Helper()
	harness := self.startAsleep(t)
	opened, err := harness.Reopen(t.Context())
	return harness, opened, err
}

// The app starts again and opens no run.
func (self *testKilledApp) startAsleep(t *testing.T) *Harness {
	t.Helper()
	harness, err := NewHarness(&HarnessArgs{
		Router: self.world.router, Journal: self.world.journal, Skill: self.world.skill, Runs: self.world.runs, RunBudgets: self.world.runBudgets,
		Clock: self.clock, Tools: self.tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: self.registry, RunReader: &harnessTestRunReader{journal: self.world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	harness.reviewSettings = harnessTestSingleWorkerSettings
	harness.sessionClaims = self.first
	return harness
}

// The other device takes the session once it saw no renewal for the claim's whole term, as Switch does.
func (self *testKilledApp) take(t *testing.T) *harnessSessionLease {
	t.Helper()
	if _, err := self.second.acquire(t.Context(), self.runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the killed app's claim doesn't stand:", err)
	}
	self.second.clock.(*harnessTestClock).Advance(self.second.settings.SessionClaimDuration + time.Second)
	lease, err := self.second.acquire(t.Context(), self.runId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.release)
	return lease
}

// The devices that the run's record says it went on on.
func (self *testKilledApp) movedTo(t *testing.T) []Id {
	t.Helper()
	nodes, err := (&harnessTestRunReader{journal: self.world.journal}).Nodes(t.Context(), self.runId)
	if err != nil {
		t.Fatal(err)
	}
	devices := []Id{}
	for _, node := range nodes {
		mark := &harnessActMark{}
		if harnessIsActEntry(node.Entry) && json.Unmarshal(node.Entry.Field("data"), mark) == nil && mark.State == harnessActMoved {
			devices = append(devices, *mark.Device)
		}
	}
	return devices
}

func (self *testKilledApp) isRegistered() bool {
	runs, _ := self.registry.List()
	return len(runs) != 0
}

// Nothing of the run was sent again.
func (self *testKilledApp) wantNoWork(t *testing.T) {
	t.Helper()
	if calls := len(self.world.router.made()); calls != 1 || len(self.began) != 0 {
		t.Fatalf("%d model calls, and the tool began %d more times", calls, len(self.began))
	}
}

// The run ended, once, and no agent has it.
func (self *testKilledApp) wantEnded(t *testing.T, harness *Harness, deviceId Id) {
	t.Helper()
	self.wantNoWork(t)
	if devices := self.movedTo(t); !slices.Equal(devices, []Id{deviceId}) || self.isRegistered() {
		t.Fatalf("the run says that it went on on %v, want %s; registered %t", devices, deviceId, self.isRegistered())
	}
	if _, isOpen := harness.agentOf(self.agentId); isOpen {
		t.Fatal("an agent has the run")
	}
}

// Killed, switched to the other device, started again.
func TestSessionKilledThenSwitched(t *testing.T) {
	app := newTestKilledApp(t)
	taken := app.take(t)
	taken.release()
	for range 2 {
		harness, opened, err := app.start(t)
		if err != nil || len(opened) != 0 {
			t.Fatalf("%d agents, %v", len(opened), err)
		}
		app.wantEnded(t, harness, taken.claim.Holder)
	}
}

// Started again while the other device still starts its run. It goes on there, or that device gives the session back.
func TestSessionKilledWhileSwitching(t *testing.T) {
	for _, stands := range []bool{true, false} {
		func() {
			t.Log(map[bool]string{true: "it goes on there", false: "it is given back"}[stands])
			app := newTestKilledApp(t)
			taken := app.take(t)
			harness, opened, err := app.start(t)
			if !errors.Is(err, ErrSessionClaimHeld) || len(opened) != 0 || !app.isRegistered() || len(app.movedTo(t)) != 0 {
				t.Fatalf("%d agents, %v", len(opened), err)
			}
			if stands {
				taken.release()
				testAwaitSteps(t, "the end of the run", app.clock, app.first.settings.SessionClaimAskAgainAfter, func() bool { return !app.isRegistered() })
				app.wantEnded(t, harness, taken.claim.Holder)
				return
			}
			taken.passOn(false)
			var agent *harnessAgent
			testAwaitSteps(t, "the agent", app.clock, app.first.settings.SessionClaimAskAgainAfter, func() bool {
				agent, _ = harness.agentOf(app.agentId)
				return agent != nil
			})
			app.wantNoWork(t)
			app.world.router.script(harnessTextCall("Here."))
			if reason, _ := testPromptEnd(t, agent, "Hello again."); reason != HarnessStopEnded {
				t.Fatalf("the prompt ended with %q", reason)
			}
			if !agent.lease.live() || len(app.world.router.made()) != 2 || len(app.movedTo(t)) != 0 {
				t.Fatal("the session didn't go on here")
			}
		}()
	}
}

// Started where nothing says who has the session, as behind a sign-in page: it opens by itself once the claim can be read.
func TestSessionKilledThenStartedWithoutAnAnswer(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault func(request *http.Request) (*http.Response, error)
	}{
		{name: "a certificate nobody vouches for", fault: testLinkFails(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}})},
		{name: "a gateway's page", fault: testLinkRefuses(t, http.StatusBadGateway, 0)},
	} {
		func() {
			t.Log(c.name)
			app := newTestKilledApp(t)
			app.link.set(c.fault)
			harness, opened, err := app.start(t)
			if !errors.Is(err, ErrSessionClaimUnavailable) || errors.Is(err, ErrSessionClaimHeld) || len(opened) != 0 || !app.isRegistered() {
				t.Fatalf("%d agents, %v", len(opened), err)
			}
			app.link.set(nil)
			testAwaitSteps(t, "the agent", app.clock, app.first.settings.SessionClaimAskAgainAfter, func() bool {
				_, isOpen := harness.agentOf(app.agentId)
				return isOpen
			})
			app.wantNoWork(t)
		}()
	}
}

// Nobody took the session: the app has it again at once, also from the claim that its last life left.
func TestSessionKilledComesBack(t *testing.T) {
	app := newTestKilledApp(t)
	_, opened, err := app.start(t)
	if err != nil || len(opened) != 1 {
		t.Fatalf("%d agents, %v", len(opened), err)
	}
	app.wantNoWork(t)
	agent := opened[0].(*harnessAgent)
	if !agent.lease.live() || agent.lease.isUnasked() {
		t.Fatal("the app doesn't have its session")
	}
	// one lease has it, so no second one gets it, not even a run that is resumed
	if _, err := app.first.resume(t.Context(), app.runId, true); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("two leases of one app:", err)
	}
	app.world.router.script(harnessTextCall("Here."))
	if reason, _ := testPromptEnd(t, agent, "Hello again."); reason != HarnessStopEnded || len(app.world.router.made()) != 2 {
		t.Fatalf("the prompt ended with %q after %d calls of the model", reason, len(app.world.router.made()))
	}
}

// A start that opens no run asks who has its session all the same: the run ends where the session went on elsewhere, and else the session
// is given up, so that another device has it at once and in no doubt about this one.
func TestSessionKilledAndLeftAsleep(t *testing.T) {
	for _, c := range []struct {
		name string
		// the other device took the session, and its run stands
		isTaken, stands bool
		isOffline       bool
		want            error
	}{
		{name: "nobody took it"},
		{name: "it went on elsewhere", isTaken: true, stands: true},
		{name: "another device takes it just now", isTaken: true, want: ErrSessionClaimHeld},
		{name: "offline", isOffline: true, want: ErrSessionClaimUnavailable},
	} {
		func() {
			t.Log(c.name)
			app := newTestKilledApp(t)
			var taken *harnessSessionLease
			if c.isTaken {
				taken = app.take(t)
			}
			if c.stands {
				taken.release()
			}
			if c.isOffline {
				app.link.set(testLinkFails(errTestNoRoute))
			}
			harness := app.startAsleep(t)
			runs, _ := app.registry.List()
			if len(runs) != 1 {
				t.Fatalf("%d runs are registered", len(runs))
			}
			if err := harness.settleSleeping(t.Context(), runs[0]); !errors.Is(err, c.want) || c.want == nil && err != nil {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if c.stands {
				app.wantEnded(t, harness, taken.claim.Holder)
				return
			}
			app.wantNoWork(t)
			if !app.isRegistered() || len(app.movedTo(t)) != 0 {
				t.Fatal("the run ended")
			}
			if c.want != nil {
				return
			}
			lease, err := app.second.acquire(t.Context(), app.runId)
			if err != nil {
				t.Fatal("not free at once:", err)
			}
			defer lease.release()
			if sessionWriterAway(lease.prior, app.writer.world.signer.sidecarId, lease.claim.Holder) {
				t.Fatal("this device counts as away")
			}
		}()
	}
}

// Started again without a network, the app can't know who has the session: it opens the run and does nothing in it.
func TestSessionKilledAndStartedOffline(t *testing.T) {
	for _, isTaken := range []bool{false, true} {
		func() {
			t.Log(map[bool]string{false: "nobody took it", true: "it went on elsewhere"}[isTaken])
			app := newTestKilledApp(t)
			holderId := Id{}
			if isTaken {
				taken := app.take(t)
				taken.release()
				holderId = taken.claim.Holder
			}
			app.link.set(testLinkFails(errTestNoRoute))
			harness, opened, err := app.start(t)
			if err != nil || len(opened) != 1 {
				t.Fatalf("%d agents, %v", len(opened), err)
			}
			agent := opened[0].(*harnessAgent)
			log := harnessCollect(t, agent)
			harnessPromptIdle(t, agent, "Hello again.")
			events := log.until(t, HarnessEventAgentSettled)
			if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopSessionNotAsked {
				t.Fatalf("the turn ended with %q", reason)
			}
			app.wantNoWork(t)
			if err := agent.Resume(t.Context()); !errors.Is(err, ErrSessionNotAsked) {
				t.Fatal("resumed:", err)
			}

			app.link.set(nil)
			if isTaken {
				app.await(t, "the end of the run", agent.lease, func() bool { return !app.isRegistered() })
				agent.waitWorkClosed()
				app.wantEnded(t, harness, holderId)
				return
			}
			app.await(t, "the claim", agent.lease, agent.lease.live)
			app.world.router.script(harnessTextCall("Here."))
			if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopEnded || len(app.world.router.made()) != 2 {
				t.Fatalf("the prompt ended with %q after %d calls of the model", reason, len(app.world.router.made()))
			}
		}()
	}
}

// The app was open all the time and its network was away: it learns at its first look that the session went on elsewhere.
func TestSessionSwitchedFromAnOpenApp(t *testing.T) {
	app := newTestKilledApp(t)
	harness, opened, err := app.start(t)
	if err != nil || len(opened) != 1 {
		t.Fatalf("%d agents, %v", len(opened), err)
	}
	app.link.set(testLinkFails(errTestNoRoute))
	taken := app.take(t)
	taken.release()
	app.link.set(nil)
	app.await(t, "the end of the run", opened[0].(*harnessAgent).lease, func() bool { return !app.isRegistered() })
	opened[0].(*harnessAgent).waitWorkClosed()
	app.wantEnded(t, harness, taken.claim.Holder)
}

// What begins by itself in a run that is open again waits until the device knows that it has the session.
func TestSessionKilledStartsNothingUnasked(t *testing.T) {
	app := newTestKilledApp(t)
	app.link.set(testLinkFails(errTestNoRoute))
	harness, opened, err := app.start(t)
	if err != nil || len(opened) != 1 {
		t.Fatalf("%d agents, %v", len(opened), err)
	}
	agent := opened[0].(*harnessAgent)
	taken := make(chan struct{}, 4)
	harness.untaken = testUntaken(func() { taken <- struct{}{} })
	harness.takeUntaken(t.Context(), agent)
	for range 30 {
		app.clock.Advance(time.Second)
	}
	if len(taken) != 0 {
		t.Fatal("the agent's messages were taken before the device could ask")
	}
	app.link.set(nil)
	app.await(t, "the messages", agent.lease, func() bool { return len(taken) != 0 })
	if agent.lease.isUnasked() || len(taken) != 1 {
		t.Fatalf("taken %d times", len(taken))
	}
}

type testUntaken func()

func (self testUntaken) Take(ctx context.Context, agent HarnessAgent) error {
	self()
	return nil
}

// A session that Switch gave back leaves no doubt about the device that had given it up before.
func TestSessionGivenBackKeepsWhoGaveItUp(t *testing.T) {
	runId := NewId()
	_, first, second := testSessionClaimPair(t, runId)
	lease, err := first.acquire(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	lease.release()
	writerId := lease.claim.Holder
	for range 2 {
		taken, err := second.acquire(t.Context(), runId)
		if err != nil {
			t.Fatal("not free at once:", err)
		}
		if sessionWriterAway(taken.prior, writerId, taken.claim.Holder) {
			t.Fatal("the device that gave the session up counts as away")
		}
		taken.passOn(false)
		if free, isAway, err := second.available(t.Context(), runId, writerId); err != nil || !free || isAway {
			t.Fatalf("free %t, away %t, %v", free, isAway, err)
		}
	}
	// the device that had it takes it back at once too
	again, err := first.resume(t.Context(), runId, true)
	if err != nil {
		t.Fatal(err)
	}
	again.release()
}

// Two devices switch in the same moment: one has the session, and the other one learns who.
func TestSessionSwitchedTwiceAtOnce(t *testing.T) {
	runId := NewId()
	_, first, second := testSessionClaimPair(t, runId)
	type answer struct {
		lease *harnessSessionLease
		err   error
	}
	answers := make(chan answer, 2)
	for _, claims := range []*harnessSessionClaims{first, second} {
		go func() {
			lease, err := claims.acquire(context.Background(), runId)
			answers <- answer{lease, err}
		}()
	}
	one, other := <-answers, <-answers
	if one.lease == nil {
		one, other = other, one
	}
	if one.lease == nil || other.lease != nil || !errors.Is(other.err, ErrSessionClaimHeld) {
		t.Fatalf("%v and %v", one.err, other.err)
	}
	var held *SessionClaimHeldError
	if !errors.As(other.err, &held) || held.Holder != one.lease.claim.Holder {
		t.Fatal("the other device doesn't learn who has the session")
	}
	one.lease.release()
}
