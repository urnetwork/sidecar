//go:build !ios_extension && !sidecar_http && !js && !sidecar_page && !ios && !android && !sdk_mobile_bind

// Exercise parked approvals and calendar replies across a change of session holder.
package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The first device's way to the store, which a takeover closes for its duration.
type testParkedStore struct {
	next http.RoundTripper
	// held for reading by each request, and for writing while none may pass
	passing sync.RWMutex
}

// Serves the request once the way is open.
func (self *testParkedStore) RoundTrip(request *http.Request) (*http.Response, error) {
	self.passing.RLock()
	defer self.passing.RUnlock()
	return self.next.RoundTrip(request)
}

// Reopen a registered run under the first of two independent signing clients.
// A second client can observe and then take over its unchanged lease.
func testParkedClaimAgent(t *testing.T, world *harnessTestWorld, original *harnessAgent, tools map[string]*HarnessToolSpec) (*harnessAgent, *harnessSessionClaims) {
	t.Helper()
	return testParkedClaimAgentOver(t, world, original, tools, world.runs)
}

func testParkedClaimAgentOver(t *testing.T, world *harnessTestWorld, original *harnessAgent, tools map[string]*HarnessToolSpec, runs HarnessRunStore) (*harnessAgent, *harnessSessionClaims) {
	t.Helper()
	writer, first, second := testSessionClaimPair(t, original.run.Id())
	client := writer.test.client
	client.args.Transport = &testParkedStore{next: client.args.Transport}
	client.http.transport = wrapSidecarApiTransport(client.args.Transport)
	restart, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: runs,
		Clock: first.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: newHarnessTestOpenRuns(), RunReader: &harnessTestRunReader{journal: world.journal},
		Gate: world.harness.gate, Approvals: world.harness.approvals, Network: world.harness.network, RunBudgets: world.harness.runBudgets,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restart.Close)
	restart.reviewSettings = world.harness.reviewSettings
	restart.openRunStarted(original)
	restart.sessionClaims = first
	opened, err := restart.Reopen(t.Context())
	if err != nil || len(opened) != 1 {
		t.Fatalf("reopen: %d agents, %v", len(opened), err)
	}
	agent := opened[0].(*harnessAgent)
	if agent.id != original.id || agent.run.Id() != original.run.Id() || !agent.sessionHeld(t.Context()) {
		t.Fatal("the reopened agent lacks the original session")
	}
	return agent, second
}

// Only the observing device's clock advances. A local deadline check on the
// first device still passes even though the signed owner has changed. A model
// call or a tool has the claim read beside it, and such a read may still be
// under way here: it waits, or it would end the lease before the check.
func testParkedTakeover(t *testing.T, agent *harnessAgent, second *harnessSessionClaims) *harnessSessionLease {
	t.Helper()
	ctx := t.Context()
	if _, err := second.acquire(ctx, agent.run.Id()); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("missing incumbent", err)
	}
	second.clock.(*harnessTestClock).Advance(91 * time.Second)
	store := agent.lease.vault.repo.Client().args.Transport.(*testParkedStore)
	store.passing.Lock()
	defer store.passing.Unlock()
	current, err := second.acquire(ctx, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(current.release)
	if !current.verify(ctx) || !agent.lease.live() {
		t.Fatal("expected a takeover while the old clock remained suspended")
	}
	return current
}

// A store that answers no request until it is released.
type testHeldStore struct {
	next     http.RoundTripper
	asked    chan struct{}
	released chan struct{}
}

// Tells of the request and waits for the release or its end.
func (self *testHeldStore) RoundTrip(request *http.Request) (*http.Response, error) {
	select {
	case self.asked <- struct{}{}:
	default:
	}
	select {
	case <-self.released:
		return self.next.RoundTrip(request)
	case <-request.Context().Done():
		return nil, request.Context().Err()
	}
}

// A model call and a tool never wait for the store (DESIGN-COMPUTE §34.10,
// D-PAR-10): a run goes on within its lease while the store answers nothing. The
// claim is read beside it, so a session another device took over while this
// device's clock stood still ends once the store answers. This is a scheduled
// run: a step of the person's own session asks for its claim first, for as long
// as SessionClaimOfflineAfter (TestSessionTurnsWithoutTheStore).
func TestSessionClaimTurnsNeverWaitForStore(t *testing.T) {
	noted := 0
	spec := harnessTestSpec(&harnessTestTool{name: "note", tier: HarnessToolTierRead,
		execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			noted++
			return &HarnessToolResult{Text: "noted", Trust: HarnessToolTrusted}, nil
		}}, false, HarnessProfileLocal)
	tools := map[string]*HarnessToolSpec{spec.Name: spec}
	world := newHarnessTestWorld(t, nil, tools, nil)
	agent, second := testParkedClaimAgentOver(t, world, world.agent(t, nil).(*harnessAgent), tools, testScheduledRuns{HarnessRunStore: world.runs})
	client := agent.lease.vault.repo.Client()
	store := &testHeldStore{next: client.args.Transport, asked: make(chan struct{}, 1), released: make(chan struct{})}
	client.http.transport = wrapSidecarApiTransport(store)

	wall, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	world.router.script(harnessToolsCall([3]string{"first", spec.Name, "{}"}), harnessToolsCall([3]string{"second", spec.Name, "{}"}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "take two notes")
	if err := agent.WaitForIdle(wall); err != nil {
		t.Fatal("a turn waited for the store", err)
	}
	if calls := len(world.router.made()); calls != 3 || noted != 2 || !agent.lease.live() {
		t.Fatalf("with no answer from the store the run made %d calls and %d notes, live %t", calls, noted, agent.lease.live())
	}
	select {
	case <-store.asked:
	case <-wall.Done():
		t.Fatal("no turn had the claim read beside it")
	}
	world.router.script(harnessTextCall("Two notes were taken."))
	if err := agent.Compact(wall, ""); errors.Is(err, ErrSessionClaimUnavailable) || wall.Err() != nil {
		t.Fatal("a compaction waited for the store", err)
	}

	current := testParkedTakeover(t, agent, second)
	close(store.released)
	select {
	case <-agent.lease.done:
	case <-wall.Done():
		t.Fatal("the former holder kept a session another device took over")
	}
	if err := agent.Prompt(wall, "too late", nil); err == nil {
		t.Fatal("a superseded agent took another prompt")
	}
	agent.Close()
	agent.waitWorkClosed()
	if !current.verify(wall) {
		t.Fatal("the former holder affected its successor")
	}
}

// A settled run's renewal never waits for the store either (DESIGN-COMPUTE §34.10, D-CACHE-13). While the run's job
// goes on, a store that answers nothing costs the run neither its cached head nor its session, whose loss would close
// the agent and end the job.
func TestSessionClaimParkedHeadNeverWaitsForStore(t *testing.T) {
	fixture := newTestHarnessCachePause(t)
	clock, harness, agent := fixture.clock, fixture.harness, fixture.agent
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, claims, _ := testSessionClaimPair(t, fixture.runId)
	lease, err := claims.acquire(ctx, fixture.runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	client := lease.vault.repo.Client()
	store := &testHeldStore{next: client.args.Transport, asked: make(chan struct{}, 1), released: make(chan struct{})}
	defer close(store.released)
	client.http.transport = wrapSidecarApiTransport(store)

	agent.lease, agent.lifeCtx, agent.lastStopReason = lease, ctx, HarnessStopEnded
	job := &harnessJob{id: "job", agent: agent}
	agent.jobs.idJobs = map[string]*harnessJob{job.id: job}
	agent.stateLock.Lock()
	head := agent.keepParkedHeadWithLock(true)
	agent.running = false
	agent.stateLock.Unlock()
	if head == nil {
		t.Fatal("the run ended with its job running, and its head was dropped")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		harness.renewWhileParked(agent, head, HarnessWaitJob, clock.Now().Add(25*time.Minute))
	}()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatalf("the renewal waited for the store: %v", err)
	}
	clock.Advance(250 * time.Second)
	select {
	case <-fixture.paid:
	case <-ctx.Done():
		t.Fatal("no renewal went out while the store answered nothing")
	}
	select {
	case <-store.asked:
	case <-ctx.Done():
		t.Fatal("no renewal had the claim read beside it")
	}
	// the read's own time runs out, which shows nothing about who holds the session
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimTimeout)
	if !lease.live() {
		t.Fatal("a store that answered nothing ended the session")
	}
	head.cancel()
	<-done
}

// A person's decision never transfers session authority. Only a still-held
// invocation can return to the gate, spend a use and perform its effect.
func TestSessionClaimParkedApproval(t *testing.T) {
	testSessionClaimParkedApproval(t, false, ApprovalStatusApproved)
}

// A late approval cannot let the former holder spend a use.
func TestSessionClaimParkedApprovalSuperseded(t *testing.T) {
	testSessionClaimParkedApproval(t, true, ApprovalStatusApproved)
}

// A denial after takeover must leave the successor's lease intact.
func TestSessionClaimParkedApprovalDeniedAfterTakeover(t *testing.T) {
	testSessionClaimParkedApproval(t, true, ApprovalStatusDenied)
}

// Park the call before deciding it and check which holder can resume it.
func testSessionClaimParkedApproval(t *testing.T, takeover bool, decision ApprovalStatusState) {
	t.Helper()
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
	tools := map[string]*HarnessToolSpec{spec.Name: spec}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	agent, second := testParkedClaimAgent(t, world, world.agent(t, nil).(*harnessAgent), tools)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	view := started[len(started)-1].ParkedCall()
	if view == nil || view.ApprovalId != approval.gate.approvalId {
		t.Fatalf("parked %+v", view)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if presentations, reserves := approval.gate.counts(); presentations != 1 || reserves != 0 || approval.effect.count() != 0 || len(world.router.made()) != 2 {
		t.Fatal("unexpected effect or turn before the decision")
	}
	var current *harnessSessionLease
	if takeover {
		current = testParkedTakeover(t, agent, second)
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, decision)
	agent.parkedWorkers.Wait()
	if takeover {
		// a denial presents nothing: the agent is told of it, and that turn is what finds out who has the session
		evsTestAwait(t, "the former holder finds out", func() bool { return !agent.lease.live() })
		agent.Close()
		agent.waitWorkClosed()
		presentations, reserves := approval.gate.counts()
		if presentations != 1 || reserves != 0 || approval.effect.count() != 0 || len(world.router.made()) != 2 {
			t.Fatalf("former holder: %d presentations %d reserves %d effects %d calls", presentations, reserves, approval.effect.count(), len(world.router.made()))
		}
		if !current.verify(t.Context()) {
			t.Fatal("closing the former holder affected the successor")
		}
		return
	}
	ended := log.until(t, HarnessEventCallResumed)
	if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != HarnessParkedRan {
		t.Fatalf("result %+v", event)
	}
	log.until(t, HarnessEventAgentSettled)
	if presentations, reserves := approval.gate.counts(); presentations != 2 || reserves != 1 || approval.effect.count() != 1 || len(world.router.made()) != 3 || !agent.sessionHeld(t.Context()) {
		t.Fatalf("current holder: %d presentations %d reserves %d effects", presentations, reserves, approval.effect.count())
	}
}

// A private card queued under a valid lease can wait through a takeover.
// Check the actual publication point and refuse replay of a spent receipt.
func TestSessionClaimParkedCalendar(t *testing.T) {
	testSessionClaimParkedCalendar(t, "held")
}

// The former holder must suppress a queued calendar card after takeover.
func TestSessionClaimParkedCalendarSuperseded(t *testing.T) {
	testSessionClaimParkedCalendar(t, "superseded")
}

// Queue a reply under a valid lease and check ownership again at publication.
func testSessionClaimParkedCalendar(t *testing.T, name string) {
	t.Helper()
	world, original, _, view, proposals := testCalendarParkedWake(t)
	agent, second := testParkedClaimAgent(t, world, original, map[string]*HarnessToolSpec{CalendarToolAdd: harnessToolSpecs[CalendarToolAdd]})
	tool, _, ok := agent.harness.Tools().Tool(CalendarToolAdd, HarnessProfileLocal)
	if !ok {
		t.Fatal("no native Calendar Add")
	}
	view.Expires = agent.harness.clock.Now().Add(time.Minute)
	const text = "a resumed answer"
	receipt := captureCalendarParkedSource(agent, tool).delivery(view, text, proposals)
	if receipt == nil {
		t.Fatal("missing receipt")
	}
	log := harnessCollect(t, agent)
	ctx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer agent.endRun()
	origin := HarnessRunOrigin(view.RunId, view.AgentId, false)
	if err := agent.deliverWake(ctx, &harnessQueued{wake: true, origin: origin, text: text, calendar: receipt}); err != nil {
		t.Fatal(err)
	}
	queued := agent.takeSteering()
	if len(queued) != 1 || queued[0].calendar != receipt {
		t.Fatal("a queued wake lost its receipt")
	}
	log.until(t, HarnessEventQueueUpdate)
	log.until(t, HarnessEventQueueUpdate)
	var current *harnessSessionLease
	if name == "superseded" {
		current = testParkedTakeover(t, agent, second)
	}
	var messages []*HarnessPiMessage
	if err := agent.deliver(ctx, queued, &messages, false); err != nil || len(messages) != 1 {
		t.Fatalf("delivery: %v", err)
	}
	receipt.publish(t.Context(), agent, origin, messages[0], 999)
	agent.emit(NewHarnessQueueUpdateEvent(nil, nil))
	cards := testCalendarProposalCards(log.until(t, HarnessEventQueueUpdate))
	if current != nil {
		if len(cards) != 0 || agent.lease.live() || !current.verify(t.Context()) {
			t.Fatalf("former holder published %d cards, live %v", len(cards), agent.lease.live())
		}
	} else if len(cards) != 1 || !agent.sessionHeld(t.Context()) {
		t.Fatalf("current holder published %d cards", len(cards))
	}
}
