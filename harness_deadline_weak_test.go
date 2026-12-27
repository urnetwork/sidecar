//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// HSTR-9. Only the test host advances the clock and publishes the first-pass check result.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Advance the synthetic clock between calls. No model argument can set a checked count or a due point.
type testWeakDeadlineRouter struct {
	*harnessScriptedRouter
	before func(int)
}

// Observe the accepted plan before releasing each scripted response.
func (self *testWeakDeadlineRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	self.before(len(self.made()))
	return self.harnessScriptedRouter.Infer(ctx, request)
}

// Bind every scripted turn to the same measured catalog entry that
// selected the starting strength, including the explicit refusal setting.
func (self *testWeakDeadlineRouter) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	if expected == nil || expected.Entry == nil || expected.Entry.HarnessStrength != HarnessStrengthWeak || !expected.Entry.Measured {
		return nil, newInferError(InferErrorModelRefused, "missing measured weak selection")
	}
	return self.Infer(ctx, request)
}

// The weak default admits an early later step and preserves it across the due point. A
// subsequent step must wait for first-pass delivery. An explicit stricter control applies early.
func TestHarnessDeadlineWeakLaterWork(t *testing.T) {
	for _, strict := range []bool{false, true} {
		var reads atomic.Int64
		inspect := harnessLoopTool("read", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
			reads.Add(1)
			return &HarnessToolResult{Text: "read kept", Trust: HarnessToolTrusted}, nil
		})
		manifest := testInferManifest()
		model := manifest.Models[0]
		model.Measured = true
		model.HarnessStrength = HarnessStrengthWeak
		if strict {
			model.HarnessSettings = &HarnessModelSettings{MeasuredOn: "2026-12-14", RefuseLater: HarnessSwitchOn}
		}
		scripted := newHarnessScriptedRouter(t)
		scripted.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
		router := &testWeakDeadlineRouter{harnessScriptedRouter: scripted}
		world := newHarnessTestWorld(t, scripted, map[string]*HarnessToolSpec{
			AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], inspect.Name: inspect,
		}, &HarnessArgs{Router: router})
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"}).(*harnessAgent)
		if !agent.weakHarness() || agent.controls.RefuseLater.enabled(false) != strict {
			t.Fatal("the signed strength or refusal control did not reach the agent")
		}
		start := world.clock.Now()
		if err := agent.canStartStep(AgentWorkStep{Id: "F", Pass: AgentWorkLater, Estimate: 1}, HarnessDeadline{}, start); err != nil {
			t.Fatalf("no deadline: %v", err)
		}
		const plan = `{"goal":"Release the report","done":"The report checks pass","first_pass":["A","B","C","D"],"deadline":"20 minutes","estimate":8,"later":[{"text":"Polish","kind":"offer","why":"readability"},{"text":"Index","kind":"offer","why":"navigation"}],"steps":[
    {"id":"A","title":"Read","state":"done","estimate":2},
    {"id":"B","title":"Write","state":"done","estimate":2},
    {"id":"C","title":"Verify","state":"todo","estimate":2},
    {"id":"D","title":"Deliver","state":"todo","estimate":2},
    {"id":"E","title":"Polish","state":"%s","pass":"later","estimate":1},
    {"id":"F","title":"Index","state":"%s","pass":"later","estimate":1}]}`
		work := func(call, e, f string) *harnessScriptedCall {
			return harnessToolsCall([3]string{call, AgentToolWorkPlan, fmt.Sprintf(plan, e, f)})
		}
		states := func() string {
			current, _ := agent.run.work.deadlinePlan()
			if current == nil || len(current.Steps) != 6 {
				return "missing"
			}
			return fmt.Sprintf("%s/%s", current.Steps[4].State, current.Steps[5].State)
		}
		var early, late, meter, ready string
		router.before = func(index int) {
			switch index {
			case 1:
				world.clock.Advance(3 * time.Minute)
				agent.deadline.lock.Lock()
				agent.deadline.current.FirstChecked = 2
				agent.deadline.lock.Unlock()
			case 2:
				early = states()
				world.clock.Advance(5*time.Minute + time.Nanosecond)
			case 3:
				world.clock.Advance(time.Minute - time.Nanosecond)
				meter = agent.deadlineMeter(world.clock.Now()).text()
			case 5:
				late = states()
				world.clock.Advance(2 * time.Minute)
				// The simulated checker and delivery have completed. Model text never sets FirstReady.
				now := world.clock.Now()
				agent.deadline.lock.Lock()
				agent.deadline.current.FirstChecked = 4
				agent.deadline.current.FirstReady = now
				agent.deadline.lock.Unlock()
			case 6:
				ready = states()
			}
		}
		scripted.script(work("initial", "todo", "todo"), work("early", "doing", "todo"), work("just-late", "doing", "doing"),
			harnessToolsCall([3]string{"read", "read", "{}"}), work("late", "doing", "doing"),
			work("delivered", "doing", "doing"), harnessTextCall("Done."))
		if err := agent.Prompt(t.Context(), "Release the report in 20 minutes", nil); err != nil {
			t.Fatal(err)
		}
		// The synthetic clock cannot advance a retry after a missing
		// scripted response. Bound only the outer join.
		guard, cancel := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
		err := agent.WaitForIdle(guard)
		cancel()
		if err != nil {
			t.Fatalf("waiting after %d model calls: %v", len(scripted.made()), err)
		}
		calls := scripted.made()
		wantEarly := "doing/todo"
		if strict {
			wantEarly = "todo/todo"
		}
		if len(calls) != 7 || early != wantEarly || late != wantEarly || ready != "doing/doing" || reads.Load() != 1 {
			t.Fatalf("calls=%d early=%s late=%s delivered=%s reads=%d", len(calls), early, late, ready, reads.Load())
		}
		for index, id := range map[int]string{3: "just-late", 5: "late"} {
			if got := testHarnessAskToolText(t, calls[index], id); !strings.Contains(got, "the first pass is due: deliver it before later work") {
				t.Fatalf("minute %s: %q", id, got)
			}
		}
		if !strings.Contains(meter, "first pass 2 of 4") || !strings.Contains(meter, "1 min behind") {
			t.Fatalf("minute nine: %q", meter)
		}
	}
}

// DUE-3. The later step a weak model sets to doing starts only once a host has idle capacity, waiting there as later
// work. The wait is the report's alone, so the plan stays readable, and it ends when the first pass comes due.
func TestHarnessDeadlineWeakLaterWaitsForIdleCapacity(t *testing.T) {
	const plan = `{"goal":"Release the report","done":"The report checks pass","first_pass":["C"],"deadline":"20 minutes","estimate":8,"later":[{"text":"Polish","kind":"offer","why":"readability"}],"steps":[
    {"id":"C","title":"Verify","state":"doing","estimate":8},
    {"id":"E","title":"Polish","state":"%s","pass":"later","estimate":1}]}`
	for _, late := range []bool{false, true} {
		manifest := testInferManifest()
		manifest.Models[0].Measured = true
		manifest.Models[0].HarnessStrength = HarnessStrengthWeak
		scripted := newHarnessScriptedRouter(t)
		scripted.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
		router := &testWeakDeadlineRouter{harnessScriptedRouter: scripted}
		world := newHarnessTestWorld(t, scripted, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Router: router})
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		var busy atomic.Bool
		id := NewId()
		source := HarnessHostSource{Local: true, SidecarId: id, Enclave: true, Allowed: func(context.Context) bool { return true },
			Sample: func(context.Context) (*HarnessHostSample, error) {
				sample := testHarnessHostSample(world.clock, id)
				if busy.Load() {
					sample.Load = 1
				}
				return &sample, nil
			}}
		pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, source)
		if err != nil {
			t.Fatal(err)
		}
		measure := func(load bool) {
			t.Helper()
			busy.Store(load)
			if _, err := pool.refresh(t.Context(), source, false); err != nil {
				t.Fatal(err)
			}
		}
		measure(false)
		world.harness.hosts = pool
		agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"}).(*harnessAgent)
		state := func() AgentWorkState {
			current, _ := agent.run.work.deadlinePlan()
			if current == nil || len(current.Steps) != 2 {
				t.Fatalf("the plan holds %+v", current)
			}
			return current.Steps[1].State
		}
		router.before = func(index int) {
			switch index {
			case 1:
				// a build of the person's takes every core while the model writes its report
				measure(true)
			case 2:
				// The simulated checker and delivery have completed.
				agent.deadline.lock.Lock()
				agent.deadline.current.FirstReady = world.clock.Now()
				agent.deadline.lock.Unlock()
			}
		}
		scripted.script(harnessToolsCall([3]string{"initial", AgentToolWorkPlan, fmt.Sprintf(plan, "todo")}),
			harnessToolsCall([3]string{"start", AgentToolWorkPlan, fmt.Sprintf(plan, "doing")}), harnessTextCall("Done."))
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Release the report in 20 minutes", nil); err != nil {
			t.Fatal(err)
		}
		wait := func() *HarnessWaitRecord {
			for {
				events := log.until(t, HarnessEventWait)
				if record := events[len(events)-1].Wait(); record.CallId == "start" && record.Cause == HarnessWaitHost {
					return record
				}
			}
		}
		opened := wait()
		if opened.Phase != HarnessWaitPhaseStart || opened.Row != "K-97" || opened.Cause != HarnessWaitHost || opened.Holds != HarnessWaitHoldsCall {
			t.Fatalf("the later step waits as %+v", opened)
		}
		pool.stateLock.Lock()
		queued := len(pool.queue) == 1 && pool.queue[0].work.rank == harnessHostLater
		pool.stateLock.Unlock()
		if !queued || state() != AgentWorkTodo {
			t.Fatalf("queued as later work %t, the step is %s", queued, state())
		}
		want, answer := AgentWorkDoing, HarnessWaitDone
		if late {
			want, answer = AgentWorkTodo, HarnessWaitCanceled
			world.clock.Advance(8*time.Minute + time.Nanosecond)
		} else {
			measure(false)
		}
		if ended := wait(); ended.Phase != HarnessWaitPhaseEnd || ended.Ended != answer {
			t.Fatalf("the wait ended as %+v, want %s", ended, answer)
		}
		log.until(t, HarnessEventToolExecutionEnd)
		if state() != want {
			t.Fatalf("the later step is %s, want %s", state(), want)
		}
		// the model's own call needs a core again
		measure(false)
		log.until(t, HarnessEventAgentSettled)
		calls := scripted.made()
		if len(calls) != 3 {
			t.Fatalf("the run made %d calls", len(calls))
		}
		if told := testHarnessAskToolText(t, calls[2], "start"); strings.Contains(told, "the first pass is due: deliver it before later work") != late {
			t.Fatalf("the model was told %q", told)
		}
	}
}

// DUE-3. A later step's wait for room can be given up by the clock that also wakes it. The wait's end says so, and does
// not say that there was room.
func TestHarnessHostWaitGivenUpAsItWakes(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	id := NewId()
	var woken atomic.Bool
	source := HarnessHostSource{Local: true, SidecarId: id, Enclave: true, Allowed: func(context.Context) bool {
		if woken.Load() {
			cancel()
		}
		return true
	}, Sample: func(context.Context) (*HarnessHostSample, error) {
		sample := testHarnessHostSample(world.clock, id)
		sample.Physical, sample.Logical = 1, 1
		return &sample, nil
	}}
	pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	first, err := agent.localLease(t.Context(), harnessHostWork{kind: "build", threads: 1, bounded: true})
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	done := make(chan error, 1)
	go func() {
		lease, err := agent.localLease(ctx, harnessHostWork{kind: "later step", rank: harnessHostLater, threads: 1, bounded: true, on: HarnessWait{CallId: "start"}})
		lease.close()
		done <- err
	}()
	log.until(t, HarnessEventWait)
	woken.Store(true)
	first.close()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("the later step's lease answered %v", err)
	}
	events := log.until(t, HarnessEventWait)
	if end := events[len(events)-1].Wait(); end.Row != "K-97" || end.Phase != HarnessWaitPhaseEnd || end.Ended != HarnessWaitCanceled {
		t.Fatalf("the wait ended as %+v", end)
	}
}
