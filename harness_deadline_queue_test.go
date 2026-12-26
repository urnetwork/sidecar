//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Admission and expiry at deterministic boundaries.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// DUE-3. Paths of launches use the mutation queue's directory rules.
func TestHarnessDeadlineBesideFirstPass(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now, text: "in one hour", origin: HarnessPersonOrigin()})
	work := &agent.run.work
	work.stateLock.Lock()
	work.current = &agentWorkGoal{goal: "login", steps: []agentWorkStepState{
		{step: AgentWorkStep{Id: "1", Title: "Fix", State: AgentWorkDoing, Makes: []string{"auth/login.go"}}},
		{step: AgentWorkStep{Id: "2", Title: "Tests", State: AgentWorkTodo, Makes: []string{"test"}}},
		{step: AgentWorkStep{Id: "3", Title: "Changelog", State: AgentWorkTodo, Makes: []string{"changes"}}},
		{step: AgentWorkStep{Id: "4", Title: "Refactor", Pass: AgentWorkLater, Estimate: 2, State: AgentWorkTodo, Makes: []string{"auth"}}},
		{step: AgentWorkStep{Id: "5", Title: "Docs", Pass: AgentWorkLater, Estimate: 2, State: AgentWorkTodo, Makes: []string{"docs"}}},
	}}
	work.stateLock.Unlock()
	reading := agent.deadlineSnapshot(now)
	if _, err := agent.childPass([]string{"AUTH"}, nil, reading, now); err == nil || !strings.Contains(err.Error(), "steps 1, 2 and 3 are open") {
		t.Fatalf("later work beside a first-pass write to the same path: %v", err)
	}
	// a weak model keeps its own order until the first pass is past due
	strength := agent.strength
	agent.strength = HarnessStrengthWeak
	if later, err := agent.childPass([]string{"auth"}, nil, reading, now); err != nil || !later {
		t.Fatalf("a weak model's own order, later=%t err=%v", later, err)
	}
	late := reading
	late.BehindMinutes = 1
	if _, err := agent.childPass([]string{"auth"}, nil, late, now); err == nil || !strings.Contains(err.Error(), "the first pass is due") {
		t.Fatalf("a weak model's later work past the first pass's time: %v", err)
	}
	agent.strength = strength
	if later, err := agent.childPass([]string{"docs"}, nil, reading, now); err != nil || !later {
		t.Fatalf("independent docs, later=%t err=%v", later, err)
	}
	if later, err := agent.childPass([]string{"test"}, nil, reading, now); err != nil || later {
		t.Fatalf("first-pass tests changed pass, later=%t err=%v", later, err)
	}
}

// DUE-13 and DUE-3. The queued first pass takes a core at a response boundary, from a later step's own agent and from a
// weak one that took a later step of its own first.
func TestHarnessDeadlineAdmitsFirstPassAtBoundary(t *testing.T) {
	for _, own := range []bool{false, true} {
		testHarnessDeadlineBoundary(t, own)
	}
}

// Has a first pass wait for the one core that later work holds.
func testHarnessDeadlineBoundary(t *testing.T, own bool) {
	t.Helper()
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 1
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Settings: settings})
	first := value.(*harnessAgent)
	later := world.agent(t, &HarnessAgentSpec{Name: "docs", laterStep: !own}).(*harnessAgent)
	for _, agent := range []*harnessAgent{first, later} {
		agent.startDeadline(&harnessInput{requested: world.clock.Now()})
		defer agent.releaseWorkSlot()
	}
	if own {
		later.strength = HarnessStrengthWeak
		steps := func(fix AgentWorkState) {
			later.run.work.stateLock.Lock()
			defer later.run.work.stateLock.Unlock()
			later.run.work.current = &agentWorkGoal{goal: "login", steps: []agentWorkStepState{
				{step: AgentWorkStep{Id: "1", Title: "Fix", State: fix, Makes: []string{"auth/login.go"}}},
				{step: AgentWorkStep{Id: "4", Title: "Docs", Pass: AgentWorkLater, State: AgentWorkDoing, Makes: []string{"docs"}}},
			}}
		}
		if steps(AgentWorkDoing); later.workRank().later {
			t.Fatal("a first-pass step under way ranks as later work")
		}
		steps(AgentWorkTodo)
	}
	if err := later.takeWorkSlot(t.Context()); err != nil {
		t.Fatal(err)
	}
	firstLog, laterLog := harnessCollect(t, first), harnessCollect(t, later)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstResult, laterResult := make(chan error, 1), make(chan error, 1)
	go func() { firstResult <- first.takeWorkSlot(ctx) }()
	firstLog.until(t, HarnessEventWait)
	go func() { laterResult <- later.pauseLaterWork(ctx) }()
	laterLog.until(t, HarnessEventWait)
	select {
	case err := <-firstResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("queued first pass never got the core")
	}
	select {
	case err := <-laterResult:
		t.Fatalf("resumed before its core was free: %v", err)
	default:
	}
	first.releaseWorkSlot()
	select {
	case err := <-laterResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("did not resume on an idle core")
	}
}

// DUE-13. A child that delivered its first pass still owes its parent's the
// answer, which is first-pass work until the parent has delivered too.
func TestHarnessDeadlineChildOwesItsAnswer(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	parent := value.(*harnessAgent)
	child := world.agent(t, &HarnessAgentSpec{Name: "check"}).(*harnessAgent)
	set := func(agent *harnessAgent, change func(clock *HarnessDeadline)) {
		agent.deadline.lock.Lock()
		defer agent.deadline.lock.Unlock()
		change(&agent.deadline.current)
	}
	for _, agent := range []*harnessAgent{parent, child} {
		agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in one hour", origin: HarnessPersonOrigin()})
	}
	deliver := func(clock *HarnessDeadline) { clock.FirstReady = world.clock.Now() }
	check := func(what string, later bool) {
		t.Helper()
		if rank := child.workRank(); rank.later != later {
			t.Fatalf("%s ranks later %t", what, rank.later)
		}
	}
	set(child, deliver)
	check("an agent of its own past its first pass", true)
	child.parent = parent
	check("a child that has only its answer left", false)
	set(child, func(clock *HarnessDeadline) { clock.LaterCount = 1 })
	check("a child with later items of its own", true)
	set(child, func(clock *HarnessDeadline) { clock.LaterCount = 0 })
	child.spec.laterStep = true
	check("a later step's child", true)
	child.spec.laterStep = false
	set(parent, deliver)
	check("a child whose parent delivered", true)
}

// DUE-9. A change re-arms the run limit on a real K-33 wait.
func TestHarnessDeadlineQueuedWaitMovesWithClock(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 1
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Settings: settings})
	hold := value.(*harnessAgent)
	if err := hold.takeWorkSlot(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer hold.releaseWorkSlot()
	queued := world.agent(t, &HarnessAgentSpec{Name: "queued"}).(*harnessAgent)
	queued.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	log := harnessCollect(t, queued)
	result := make(chan error, 1)
	go func() { result <- queued.takeWorkSlot(t.Context()) }()
	log.until(t, HarnessEventWait)
	if _, err := queued.changeDeadline(world.clock.Now(), HarnessDeadlineChange{Extend: 5 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(20 * time.Minute)
	select {
	case err := <-result:
		t.Fatalf("old clock ended wait: %v", err)
	default:
	}
	world.clock.Advance(5 * time.Minute)
	select {
	case err := <-result:
		if !errors.Is(err, ErrHarnessWaitDeadline) {
			t.Fatalf("queued end: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("wait did not finish at changed deadline")
	}
}

// DUE-1, §35.6. A command stopped at the run's limit has its own bound to end in, and is then timed out with what it
// printed, not a command that never confirmed its end.
func TestHarnessDeadlineStoppedCommandEnds(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	log := harnessCollect(t, agent)
	process, stop, completed := newTestHarnessEnclaveProcess(100)
	process.stdout.Write([]byte("half the build"))
	ctx := harnessCallContext(t.Context(), agent.newLoopCall(agent.Run(), &HarnessPiToolCall{Name: harnessToolBash, Id: "build"}))
	type answer struct {
		outcome *harnessEnclaveProcessOutcome
		err     error
	}
	result := make(chan answer, 1)
	go func() {
		outcome, err := process.wait(ctx, world.clock, time.Hour, 10*time.Second)
		result <- answer{outcome: outcome, err: err}
	}()
	log.until(t, HarnessEventWait)
	world.clock.Advance(20 * time.Minute)
	select {
	case <-stop:
	case <-time.After(20 * time.Second):
		t.Fatal("the run's limit did not stop the command")
	}
	for opened := false; !opened; {
		events := log.until(t, HarnessEventWait)
		wait := events[len(events)-1].Wait()
		opened = wait.Phase == HarnessWaitPhaseStart && wait.On == "the stopped command and its streams to close"
	}
	world.clock.Advance(5 * time.Second)
	completed(harnessEnclaveProcessCompletion{finishedAt: world.clock.Now(), exitCode: -1, stopped: true})
	select {
	case got := <-result:
		if got.err != nil || got.outcome == nil || !got.outcome.timedOut || got.outcome.stdout != "half the build" {
			t.Fatalf("the stopped command returned %+v, %v", got.outcome, got.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the stopped command's wait did not end")
	}
}

// The times at which something the agent started, or waits for, ends by its run's clock. What ends a wait is set before
// the wait's start is told.
func (self *harnessAgent) testLimits() []time.Time {
	self.deadline.lock.Lock()
	defer self.deadline.lock.Unlock()
	dues := []time.Time{}
	for action := range self.deadline.actions {
		if !action.due.IsZero() {
			dues = append(dues, action.due)
		}
	}
	return dues
}

// DUE-1. The run's deadline that passes while a stopped command ends leaves it the time it has for that, so the call
// still gives what the command printed.
func TestHarnessDeadlinePassesAsAStoppedCommandEnds(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	log := harnessCollect(t, agent)
	process, stop, completed := newTestHarnessEnclaveProcess(100)
	process.stdout.Write([]byte("half the build"))
	ctx := harnessCallContext(t.Context(), agent.newLoopCall(agent.Run(), &HarnessPiToolCall{Name: harnessToolBash, Id: "build"}))
	type answer struct {
		outcome *harnessEnclaveProcessOutcome
		err     error
	}
	result := make(chan answer, 1)
	go func() {
		// the command's own time ends half a minute before the run's, and its end may take a minute
		outcome, err := process.wait(ctx, world.clock, 19*time.Minute+30*time.Second, time.Minute)
		result <- answer{outcome: outcome, err: err}
	}()
	log.until(t, HarnessEventWait)
	world.clock.Advance(19*time.Minute + 30*time.Second)
	<-stop
	for opened := false; !opened; {
		events := log.until(t, HarnessEventWait)
		wait := events[len(events)-1].Wait()
		opened = wait.Phase == HarnessWaitPhaseStart && wait.On == "the stopped command and its streams to close"
	}
	if limits := agent.testLimits(); len(limits) != 0 {
		t.Fatalf("the wait for the stopped command would end at %v", limits)
	}
	world.clock.Advance(45 * time.Second)
	completed(harnessEnclaveProcessCompletion{finishedAt: world.clock.Now(), exitCode: -1, stopped: true})
	if got := <-result; got.err != nil || got.outcome == nil || !got.outcome.timedOut || got.outcome.stdout != "half the build" {
		t.Fatalf("the stopped command returned %+v, %v", got.outcome, got.err)
	}
}
