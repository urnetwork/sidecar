//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// One launch of the step on another device, driven by the test.
type testMovedChild struct {
	host     Id
	name     string
	settled  chan func()
	held     chan func()
	canceled chan struct{}
	cancel   sync.Once
	// Open while a move waits for this launch to end.
	ending chan struct{}
	ended  chan struct{}
	check  func(context.Context, *harnessAgent, string) (string, error)
	parent *harnessAgent
}

// Its answer passes the declared check.
func (self *testMovedChild) Checked() bool { return true }

// The scheduler stops it, as may the end of its room.
func (self *testMovedChild) Cancel() { self.cancel.Do(func() { close(self.canceled) }) }

// A move waits here until the test ends the child.
func (self *testMovedChild) end() {
	self.Cancel()
	close(self.ending)
	<-self.ended
}

// The test ends the child when it wants.
func (self *testMovedChild) onDone(settled func()) {
	self.settled <- sync.OnceFunc(func() {
		settled()
		close(self.ended)
	})
}

// The test reports the host as full when it wants.
func (self *testMovedChild) onHeld(held func()) { self.held <- held }

// The device's answer, read as the parent reads any remote child's.
func (self *testMovedChild) parentAnswer(ctx context.Context) (*HarnessOrigin, string, error) {
	canonical, err := self.check(ctx, self.parent, "true")
	return HarnessRunOrigin(Id{3}, Id{4}, true), canonical, err
}

// A person's own devices, an agent on the first of them, and one plan step
// that is under way.
type testMoveWorld struct {
	*harnessTestWorld
	agent    *harnessAgent
	pool     *HarnessHostPool
	ctx      context.Context
	place    *harnessStepPlace
	launched chan *testMovedChild
	// The load each device reports, in hundredths, by its number.
	loads [4]atomic.Int64
	// Runs as another device is asked to launch the step.
	before func()
}

// The devices 1 to 3 with the loads given in hundredths.
func newTestMoveWorld(t *testing.T, loads ...int64) *testMoveWorld {
	t.Helper()
	world, value := newHarnessWorkEventWorld(t, nil)
	self := &testMoveWorld{harnessTestWorld: world, agent: value.(*harnessAgent), launched: make(chan *testMovedChild, 4)}
	agent := self.agent
	sources := []HarnessHostSource{}
	for i, load := range loads {
		id := Id{byte(i + 1)}
		self.loads[i+1].Store(load)
		sources = append(sources, HarnessHostSource{SidecarId: id, Local: i == 0, Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
			Sample: func(context.Context) (*HarnessHostSample, error) {
				sample := testHarnessHostSample(world.clock, id)
				sample.Load = float64(self.loads[id[0]].Load()) / 100
				return &sample, nil
			}})
		if i == 0 {
			continue
		}
		sources[i].launch = func(ctx context.Context, parent *harnessAgent, spec *HarnessLaunchSpec) (harnessPlacedChild, error) {
			if self.before != nil {
				self.before()
			}
			check, err := parent.harness.remoteReader(spec.AnswerSchema, nil)
			if err != nil {
				return nil, err
			}
			child := &testMovedChild{host: id, name: spec.Name, settled: make(chan func(), 1), held: make(chan func(), 1),
				canceled: make(chan struct{}), ending: make(chan struct{}), ended: make(chan struct{}), check: check, parent: parent}
			self.launched <- child
			return child, nil
		}
	}
	pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, sources...)
	if err != nil {
		t.Fatal(err)
	}
	self.pool, world.harness.hosts = pool, pool
	self.report(t)
	self.ctx, err = agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		agent.stateLock.Lock()
		agent.steering = nil
		agent.stateLock.Unlock()
		agent.endRun()
	})
	step := AgentWorkStep{Id: "answer", Title: "Compare", Estimate: 1, State: AgentWorkDoing, Agent: &AgentWorkLaunch{Model: harnessTestModel,
		Instructions: "Compare", AnswerSchema: []byte(`{"type":"boolean"}`), Tools: []string{AgentToolWorkPlan}}}
	agent.run.work.current = &agentWorkGoal{goal: "Compare", revision: 1, steps: []agentWorkStepState{{launch: "held", step: step}}}
	self.place = &harnessStepPlace{receipt: &harnessStepReceipt{Goal: 1, Step: step.Id, Launch: "held", State: AgentWorkDoing}, step: step,
		spec: &HarnessLaunchSpec{Name: "step-held", AnswerSchema: step.Agent.AnswerSchema, Model: step.Agent.Model, Instructions: step.Agent.Instructions, Tools: step.Agent.Tools}}
	return self
}

// Every device reports.
func (self *testMoveWorld) report(t *testing.T) {
	t.Helper()
	for _, source := range self.pool.sourceSnapshot() {
		if _, err := self.pool.refresh(t.Context(), source, false); err != nil {
			t.Fatal(err)
		}
	}
}

// The next value of c, within the fixture's own bound.
func testMoveNext[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-c:
		return value
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatalf("%s before the fixture deadline", what)
	}
	panic("unreachable")
}

// Reads state until it holds, within the fixture's own bound.
func testMoveUntil(t *testing.T, what string, holds func() bool) {
	t.Helper()
	bound := time.After(testScaled(30 * time.Second))
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for !holds() {
		select {
		case <-poll.C:
		case <-bound:
			t.Fatalf("%s before the fixture deadline", what)
		}
	}
}

// What is still to wake the parent, once it is count.
func (self *testMoveWorld) waking(t *testing.T, count int) {
	t.Helper()
	testMoveUntil(t, "the run waits for something else", func() bool {
		self.agent.stateLock.Lock()
		defer self.agent.stateLock.Unlock()
		return self.agent.wakingCount == count
	})
}

// The step's reports to the run, once there is one.
func (self *testMoveWorld) reports(t *testing.T) []*harnessQueued {
	t.Helper()
	var reports []*harnessQueued
	testMoveUntil(t, "the step did not report", func() bool {
		self.agent.stateLock.Lock()
		defer self.agent.stateLock.Unlock()
		reports = slices.Clone(self.agent.steering)
		return len(reports) != 0
	})
	return reports
}

// The search for another host ended.
func (self *testMoveWorld) searched(t *testing.T) {
	t.Helper()
	testMoveUntil(t, "the search did not end", func() bool {
		self.place.stateLock.Lock()
		defer self.place.stateLock.Unlock()
		return !self.place.looking
	})
}

// Starts the step on this device, and has its child make a call there.
func (self *testMoveWorld) startWaitingHere(t *testing.T) (*harnessAgent, chan error) {
	t.Helper()
	self.router.script(&harnessScriptedCall{events: harnessTextCall("never").events, release: make(chan struct{})})
	if err := self.agent.startHere(self.ctx, self.place); err != nil {
		t.Fatal(err)
	}
	harnessLaunchRequest(t, self.router)
	child := func() *harnessAgent {
		self.agent.stateLock.Lock()
		defer self.agent.stateLock.Unlock()
		for id := range self.agent.childIds {
			child, _ := self.harness.agentOf(id)
			return child
		}
		return nil
	}()
	if child == nil {
		t.Fatal("the step did not start here")
	}
	ended := make(chan error, 1)
	go func() {
		lease, err := child.localLease(child.lifeCtx, harnessHostWork{kind: "read", short: true, bounded: true, restartable: true})
		lease.close()
		ended <- err
	}()
	testMoveUntil(t, "the child's call did not wait", func() bool {
		self.clock.stateLock.Lock()
		defer self.clock.stateLock.Unlock()
		hold := self.clock.now.Add(self.pool.settings.MoveWait)
		for _, timer := range self.clock.timers {
			if timer.at.Equal(hold) {
				return true
			}
		}
		return false
	})
	return child, ended
}

// DUE-22. What a device can't keep goes to another host with room, and only
// once the hold is over: the child here has ended before the next one
// starts, and the step gets that one's answer and no report of the first.
func TestHarnessHostsStepLeavesAFullDevice(t *testing.T) {
	world := newTestMoveWorld(t, 100, 100, 25)
	child, ended := world.startWaitingHere(t)
	world.before = func() {
		if !child.isClosed() {
			t.Error("the step ran on two hosts at once")
		}
	}
	world.clock.Advance(world.pool.settings.MoveWait - time.Nanosecond)
	if child.heldUp() || len(world.launched) != 0 {
		t.Fatal("the step looked for another host before the hold was over")
	}
	world.clock.Advance(time.Nanosecond)
	moved := testMoveNext(t, world.launched, "the step did not move")
	if moved.host != (Id{3}) || moved.name != "step-held-2" {
		t.Fatalf("the step moved to %v as %q", moved.host, moved.name)
	}
	if err := testMoveNext(t, ended, "the call here did not end"); err == nil {
		t.Fatal("the call of the step that left got room here")
	}
	settle := testMoveNext(t, moved.settled, "nobody waits for the moved step")
	// the step that runs elsewhere will still wake this run
	world.waking(t, 1)
	settle()
	world.waking(t, 0)
	if reports := world.reports(t); len(reports) != 1 || reports[0].step.State != AgentWorkDone || reports[0].step.Launch != "held" ||
		!strings.Contains(reports[0].text, "true") {
		t.Fatalf("the step's reports: %+v", reports)
	}
}

// DUE-22. With no room anywhere the step waits where it is, and goes once a
// host has some. It moves once and then stays.
func TestHarnessHostsStepWaitsForRoomElsewhere(t *testing.T) {
	world := newTestMoveWorld(t, 100, 25, 100)
	placed, err := world.agent.placeStep(world.ctx, world.place)
	if err != nil || !placed {
		t.Fatalf("placed=%t %v", placed, err)
	}
	first := testMoveNext(t, world.launched, "the step did not start")
	held := testMoveNext(t, first.held, "nobody hears the host")
	held()
	world.searched(t)
	world.loads[3].Store(25)
	world.report(t)
	// no host has reported since the last search
	held()
	world.searched(t)
	select {
	case <-first.canceled:
		t.Fatal("the step left its host with no other")
	default:
	}
	world.clock.Advance(world.pool.settings.SampleInterval)
	held()
	// The next start waits until the first launch's link is closed.
	testMoveNext(t, first.ending, "the step did not leave its host")
	if len(world.launched) != 0 {
		t.Fatal("the step ran on two hosts at once")
	}
	testMoveNext(t, first.settled, "nobody waits for the first launch")()
	second := testMoveNext(t, world.launched, "the step did not start again")
	if second.host != (Id{3}) {
		t.Fatalf("the step moved to %v", second.host)
	}
	world.loads[1].Store(25)
	world.clock.Advance(world.pool.settings.SampleInterval)
	testMoveNext(t, second.held, "nobody hears the second host")()
	settle := testMoveNext(t, second.settled, "nobody waits for the second launch")
	select {
	case <-second.canceled:
		t.Fatal("the step moved again")
	default:
	}
	world.agent.stateLock.Lock()
	reports := len(world.agent.steering)
	world.agent.stateLock.Unlock()
	if reports != 0 {
		t.Fatal("the launch that left reported for the step")
	}
	settle()
	if reports := world.reports(t); len(reports) != 1 || reports[0].step.State != AgentWorkDone {
		t.Fatalf("the step's reports: %+v", reports)
	}
}

// DUE-22. Once the run has read something untrusted, a step on another
// device can only come home, and a step at home stays there.
func TestHarnessHostsTaintedStepMovesOnlyHome(t *testing.T) {
	world := newTestMoveWorld(t, 100, 25, 25)
	if placed, err := world.agent.placeStep(world.ctx, world.place); err != nil || !placed {
		t.Fatalf("placed=%t %v", placed, err)
	}
	first := testMoveNext(t, world.launched, "the step did not start")
	held := testMoveNext(t, first.held, "nobody hears the host")
	if err := world.agent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	held()
	world.searched(t)
	select {
	case <-first.canceled:
		t.Fatal("a step of a tainted run left for another device")
	default:
	}
	world.loads[1].Store(25)
	world.clock.Advance(world.pool.settings.SampleInterval)
	world.report(t)
	world.router.script(harnessTextCall("true"))
	held()
	testMoveNext(t, first.ending, "the step did not leave its host")
	testMoveNext(t, first.settled, "nobody waits for the first launch")()
	harnessLaunchRequest(t, world.router)
	reports := world.reports(t)
	if len(world.launched) != 0 || len(reports) != 1 || reports[0].step.State != AgentWorkDone {
		t.Fatalf("%d launches on another device, and the step's reports: %+v", len(world.launched), reports)
	}
	if targets := world.agent.placeTargets(t.Context(), world.place.after(Id{1})); len(targets) != 0 {
		t.Fatalf("a step of a tainted run may leave this device for %v", targets)
	}
}

// DUE-22. A person who stops the run while one of its steps is on the way to
// another host stops the step too, and it starts nowhere again. A step of a run
// that was stopped looks for no host.
func TestHarnessHostsStopEndsAMove(t *testing.T) {
	for _, before := range []bool{false, true} {
		world := newTestMoveWorld(t, 100, 25, 25)
		if placed, err := world.agent.placeStep(world.ctx, world.place); err != nil || !placed {
			t.Fatalf("placed=%t %v", placed, err)
		}
		first := testMoveNext(t, world.launched, "the step did not start")
		held := testMoveNext(t, first.held, "nobody hears the host")
		settle := testMoveNext(t, first.settled, "nobody waits for the first launch")
		if before {
			world.agent.Abort()
			held()
			world.searched(t)
			select {
			case <-first.canceled:
				t.Fatal("a step of a stopped run left for another host")
			default:
			}
			settle()
			continue
		}
		held()
		testMoveNext(t, first.ending, "the step did not leave its host")
		world.agent.Abort()
		settle()
		world.searched(t)
		if reports := world.reports(t); len(world.launched) != 0 || len(reports) != 1 || reports[0].step.State != AgentWorkFailed ||
			!strings.Contains(reports[0].text, "the run was stopped") {
			t.Fatalf("%d launches after the stop, and the step's reports: %+v", len(world.launched), reports)
		}
	}
}

// DUE-22. An answer and a move race for one launch, and only the first of
// them counts.
func TestHarnessStepPlaceEndsOnce(t *testing.T) {
	answered, left := &harnessStepPlace{}, &harnessStepPlace{}
	if !answered.settle() || answered.leave() || !answered.settle() || !left.leave() || left.settle() || left.leave() {
		t.Fatal("a launch ended twice")
	}
	now := time.Unix(1, 0)
	place := &harnessStepPlace{}
	if !place.look(now, time.Second) || place.look(now.Add(time.Minute), time.Second) {
		t.Fatal("two searches at once")
	}
	place.looked()
	if place.look(now.Add(time.Second-1), time.Second) || !place.look(now.Add(time.Second), time.Second) {
		t.Fatal("a search before anything new was reported")
	}
}

// DUE-22. A device tells the step's own parent that it keeps the child
// waiting, and nothing of why. A child its person spoke to stays, and an
// enclave keeps its work.
func TestHarnessHostsChildReportsItIsHeld(t *testing.T) {
	world := newTestMoveWorld(t, 100, 100)
	child, _ := world.startWaitingHere(t)
	reads := func() *harnessChildCompletion {
		t.Helper()
		completion, err := child.childCompletion(t.Context(), nil)
		if err != nil || completion.Ended {
			t.Fatalf("%+v %v", completion, err)
		}
		return completion
	}
	early := reads()
	world.clock.Advance(world.pool.settings.MoveWait)
	late := reads()
	if early.Held || !late.Held {
		t.Fatalf("held %t before the hold and %t after it", early.Held, late.Held)
	}
	before, err := json.Marshal(early)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(late)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(before), "held") || strings.TrimSuffix(string(after), `,"held":true}`)+"}" != string(before) {
		t.Fatalf("the device told more: %s, then %s", before, after)
	}
	child.Steer("Compare the second one too")
	if reads().Held {
		t.Fatal("a child its person spoke to asked to move")
	}
	child.stateLock.Lock()
	child.steering = nil
	child.stateLock.Unlock()
	world.pool.stateLock.Lock()
	world.pool.hosts[Id{1}].source.Enclave = true
	world.pool.stateLock.Unlock()
	if reads().Held {
		t.Fatal("an enclave gave up its work")
	}
}
