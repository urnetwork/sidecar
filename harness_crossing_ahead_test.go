//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The yes a person gives before a private run's call crosses into its container (ENC-3): what it counts for, what it
// holds for, and that no job or early read waits for one that cannot come.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A run that used the container of an enclave that reaches out, and holds something private.
func newTestHarnessBothMarks(t *testing.T) (*HarnessRun, *testHarnessCrossingRole, *HarnessCall) {
	t.Helper()
	run, role, call := newTestHarnessCrossing(t)
	if err := run.Taint(t.Context(), harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	if err := run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	role.view.mode = EnclaveEgressAuto
	return run, role, call
}

// ENC-3, section 34.6 and QD-2062. A job's run goes on from the entry its person's yes would be for, so a job that comes
// to a crossing asks nobody: its agent is told at once to call again in a way that waits.
func TestHarnessCrossingRefusesAJob(t *testing.T) {
	run, _, call := newTestHarnessBothMarks(t)
	gate := &harnessYesTestGate{}
	run.gate = gate
	ctx := harnessCallContext(t.Context(), call)
	call.job = &harnessJob{agent: call.agent}
	if err := run.Mark(ctx, HarnessMarkPrivate); !errors.Is(err, ErrConnectionPrivateContainer) || errors.Is(err, errHarnessCrossingJob) {
		t.Fatalf("a call in the foreground: %v", err)
	}
	call.job.id = NewId().String()
	for _, err := range []error{run.Mark(ctx, HarnessMarkPrivate), run.Taint(ctx, harnessContainerTaint)} {
		if !errors.Is(err, errHarnessCrossingJob) || !errors.Is(err, ErrConnectionPrivateContainer) || !strings.Contains(err.Error(), "again without background") {
			t.Fatalf("a job's crossing: %v", err)
		}
	}
	if len(gate.summaries) != 0 {
		t.Fatalf("the person was asked %d times for a yes that could not hold", len(gate.summaries))
	}
}

// A yes given before the call started is good for the one crossing its tool then makes, into the container, while the
// enclave is as the person saw it.
func TestHarnessCrossingAheadCountsOnce(t *testing.T) {
	run, role, call := newTestHarnessBothMarks(t)
	ctx := harnessCallContext(t.Context(), call)
	call.job = &harnessJob{agent: call.agent, id: NewId().String()}
	yes := *role.view

	call.crossed = &yes
	if err := run.Mark(ctx, HarnessMarkPrivate); !errors.Is(err, errHarnessCrossingJob) {
		t.Fatalf("the yes let the call cross the other way: %v", err)
	}
	if err := run.Taint(ctx, harnessContainerTaint); err != nil {
		t.Fatalf("the crossing the person agreed to: %v", err)
	}
	if err := run.Taint(ctx, harnessContainerTaint); !errors.Is(err, errHarnessCrossingJob) {
		t.Fatalf("a second crossing on one yes: %v", err)
	}

	call.crossed = &yes
	role.view.dials = true
	if err := run.Taint(ctx, harnessContainerTaint); !errors.Is(err, errHarnessCrossingJob) || call.crossed != nil {
		t.Fatalf("the yes held in an enclave that reaches more: %v", err)
	}
}

// A command the kernel killed for memory is queued again as the same call, so the yes its person gave holds for that
// attempt too, and a job, which can ask nobody, is not refused its second one.
func TestHarnessCrossingAheadHoldsForEachAttempt(t *testing.T) {
	const gib = int64(1) << 30
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Available = sample.Total
	world.harness.hosts = testHarnessHostPool(t, world.clock, &sample).hosts
	world.harness.container, agent.profile = newTestHarnessBashContainer(), HarnessProfileEnclave
	call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileEnclave, ToolCallId: "build", ToolName: harnessToolBash})
	call.agent, call.tier = agent, HarnessToolTierWrite
	yes := &harnessCrossingView{}
	call.crossed = yes
	attempts := 0
	tool := &harnessTestTool{name: harnessToolBash, tier: HarnessToolTierWrite, execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		attempts += 1
		if call.crossed != yes {
			t.Errorf("attempt %d holds the yes for %v", attempts, call.crossed)
		}
		// its crossing takes the yes
		call.crossed = nil
		if attempts == 1 {
			call.memoryKill.set(10 * gib)
		}
		return &HarnessToolResult{Text: "{}", Trust: HarnessToolUntrusted}, nil
	}}
	if _, err := call.executeOnHost(t.Context(), tool, []byte(`{"command":"make"}`), nil); err != nil || attempts != 2 {
		t.Fatalf("a command killed once ran %d times: %v", attempts, err)
	}
}

// A run that turns private, or an enclave that changes, once a call has started is asked about by its tool. That yes too
// holds for the attempt after a memory kill, which may be a job's by then and could ask nobody. One to private data into
// the run says nothing of the container.
func TestHarnessCrossingAskedByTheToolHoldsForEachAttempt(t *testing.T) {
	const gib = int64(1) << 30
	for _, private := range []bool{false, true} {
		world, value := newHarnessWorkEventWorld(t, nil)
		agent := value.(*harnessAgent)
		sample := testHarnessHostSample(world.clock, Id{1})
		sample.Available = sample.Total
		world.harness.hosts = testHarnessHostPool(t, world.clock, &sample).hosts
		world.harness.container, agent.profile = newTestHarnessBashContainer(), HarnessProfileEnclave
		call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileEnclave, ToolCallId: "build", ToolName: harnessToolBash})
		call.agent, call.tier = agent, HarnessToolTierWrite
		yes := &harnessCrossingView{}
		held := []*harnessCrossingView{}
		tool := &harnessTestTool{name: harnessToolBash, tier: HarnessToolTierWrite, execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			held = append(held, call.crossed)
			call.crossed = nil
			if len(held) == 1 {
				// its person says yes while the command waits
				call.agreedTo(yes, private)
				call.memoryKill.set(10 * gib)
			}
			return &HarnessToolResult{Text: "{}", Trust: HarnessToolUntrusted}, nil
		}}
		if _, err := call.executeOnHost(t.Context(), tool, []byte(`{"command":"make"}`), nil); err != nil || len(held) != 2 {
			t.Fatalf("a command killed once ran %d times: %v", len(held), err)
		}
		if held[0] != nil || (held[1] == yes) == private {
			t.Errorf("a yes to a crossing, private %t, given in the first attempt: the attempts hold %v", private, held)
		}
	}
}

// Only a private run's call that gets as far as the container is asked about before it starts.
func TestHarnessCrossingAheadAsksForWhatRuns(t *testing.T) {
	run, role, call := newTestHarnessCrossing(t)
	bash := &harnessBashTool{container: role, settings: DefaultHarnessSettings()}
	ahead := func(args string) error { return call.crossAhead(t.Context(), bash, []byte(args)) }
	if err := ahead(`{"command":"true"}`); err != nil || slices.Contains(run.TaintReasons(), harnessContainerTaint) {
		t.Fatalf("a run with nothing private: %v, tainted by %v", err, run.TaintReasons())
	}
	if err := run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	role.view.mode = EnclaveEgressAuto
	for _, args := range []string{`{}`, `{"command":""}`, `{"command":"true","timeout_s":-1}`} {
		if err := ahead(args); err != nil || slices.Contains(run.TaintReasons(), harnessContainerTaint) {
			t.Fatalf("%s, which runs nothing: %v, tainted by %v", args, err, run.TaintReasons())
		}
	}
	if err := ahead(`{"command":"true"}`); !errors.Is(err, ErrConnectionPrivateContainer) || call.crossingAhead {
		t.Fatalf("a private run's command: %v", err)
	}
	if err := call.crossAhead(t.Context(), &harnessTestTool{name: "diary"}, nil); err != nil {
		t.Fatalf("a tool outside the container: %v", err)
	}
}

// An opening's container that tells the test of each look a call takes at what its enclave reaches. A crossing looks
// before it asks its person anything.
type testHarnessWatchedContainer struct {
	*testHarnessOpeningContainer
	looked func(ctx context.Context)
}

// Tells of the look, then answers as the role does.
func (self *testHarnessWatchedContainer) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	self.looked(ctx)
	return self.testHarnessOpeningContainer.crossingView(ctx)
}

// ENC-3, sections 34.6 and 35.15. A person takes their time over a crossing, so a private run's command comes to it before
// it takes room on a host, which other runs' commands wait for, and before a call with background: true is a job, which
// could ask nobody. Where the enclave reaches nothing the command goes on from there, as the job its call asked for.
func TestHarnessCrossingAheadOfRoomAndJob(t *testing.T) {
	// what the command held when it looked
	type standing struct {
		leaseCount int
		jobCount   int
	}
	const commandId = "command"
	for _, background := range []bool{false, true} {
		for _, reaches := range []bool{false, true} {
			ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(15*time.Second))
			defer cancel()
			_, role, _ := newTestHarnessCrossing(t)
			if reaches {
				role.view.mode = EnclaveEgressAuto
			}
			container := &testHarnessWatchedContainer{looked: func(context.Context) {},
				testHarnessOpeningContainer: &testHarnessOpeningContainer{view: role.view, before: func(string) {}}}
			world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]},
				&HarnessArgs{Container: container})
			// a job's end wakes its agent
			world.router.script(harnessTextCall("Got the job."))
			sample := testHarnessHostSample(world.clock, Id{1})
			pool := testHarnessHostPool(t, world.clock, &sample).hosts
			world.harness.hosts = pool
			agent := world.agent(t, nil).(*harnessAgent)
			if err := agent.run.Mark(ctx, HarnessMarkPrivate); err != nil {
				t.Fatal(err)
			}
			jobCount := func() int {
				agent.jobs.stateLock.Lock()
				defer agent.jobs.stateLock.Unlock()
				return len(agent.jobs.idJobs)
			}
			leaseCount := func() int {
				pool.stateLock.Lock()
				defer pool.stateLock.Unlock()
				return len(pool.hosts[sample.SidecarId].active)
			}
			looks := make(chan standing, 8)
			container.looked = func(ctx context.Context) {
				if call, ok := HarnessCallFromContext(ctx); ok && call.ToolCallId() == commandId {
					looks <- standing{leaseCount: leaseCount(), jobCount: jobCount()}
				}
			}

			args, err := json.Marshal(map[string]any{"command": "true", "background": background})
			if err != nil {
				t.Fatal(err)
			}
			result := agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: commandId, Name: harnessToolBash, Arguments: args})
			agent.jobs.workers.Wait()
			if err := agent.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
			close(looks)
			got := []standing{}
			for look := range looks {
				got = append(got, look)
			}

			want := []standing{{}}
			if !reaches {
				// the tool crosses too, as it starts
				started := standing{leaseCount: 1}
				if background {
					started.jobCount = 1
				}
				want = append(want, started)
			}
			if !slices.Equal(got, want) {
				t.Errorf("a command, background %t, reaching out %t, came to its crossing holding %+v, want %+v", background, reaches, got, want)
			}
			// nobody can be asked here, so a crossing that must ask is refused, and not as a job's
			refused := result.isError && strings.Contains(result.text, "private_container") && !strings.Contains(result.text, "again without background")
			if refused != reaches || (len(container.ran(false)) != 0) == reaches {
				t.Errorf("a command, background %t, reaching out %t, ran %q and answered %s", background, reaches, container.ran(false), result.text)
			}
			if job := jobCount() != 0; job != (background && !reaches) {
				t.Errorf("a command, background %t, reaching out %t, was a job: %t", background, reaches, job)
			}
			if held := leaseCount(); held != 0 {
				t.Errorf("a command, background %t, reaching out %t, left %d holds on its host", background, reaches, held)
			}
		}
	}
}

// A read that starts while its response still comes asks its person once the response stands, for the entry the run then
// stands at. Where the response is cut, nobody is asked for a read nobody uses, and the agent does not wait for them.
func TestHarnessCrossingOfAnEarlyReadWaitsForItsResponse(t *testing.T) {
	for _, cut := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			run, role, call := newTestHarnessBothMarks(t)
			read := &harnessEarlyRead{}
			ctx := harnessCallContext(context.WithValue(t.Context(), harnessEarlyJobKey{}, read), call)
			ends := make(chan error, 1)
			go func() { ends <- run.cross(ctx, role, true, nil) }()
			synctest.Wait()
			if len(ends) != 0 {
				t.Fatalf("an early read crossed before its response stood: %v", <-ends)
			}
			read.settle(cut)
			// a second end says nothing new
			read.settle(!cut)
			err := <-ends
			if !errors.Is(err, ErrConnectionPrivateContainer) || strings.Contains(err.Error(), "its response was cut") != cut {
				t.Fatalf("an early read whose response was cut %t: %v", cut, err)
			}
		})
	}
}

// A read that waits for its response has no turn at the crossing, since what decides whether the response stands may
// cross too, as the test a review runs in the container does. It takes the turn again to ask its person, and one whose
// response was cut ends without it.
func TestHarnessCrossingOfAnEarlyReadGivesItsTurnUp(t *testing.T) {
	for _, cut := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			run, _, call := newTestHarnessBothMarks(t)
			read := &harnessEarlyRead{}
			ctx := harnessCallContext(context.WithValue(t.Context(), harnessEarlyJobKey{}, read), call)
			ends := make(chan error, 1)
			go func() { ends <- run.Mark(ctx, HarnessMarkPrivate) }()
			synctest.Wait()
			if len(ends) != 0 {
				t.Fatalf("an early read crossed before its response stood: %v", <-ends)
			}
			if run.crossingLock.take() != nil {
				t.Fatal("an early read kept its turn while it waited for its response")
			}
			read.settle(cut)
			synctest.Wait()
			if ended := len(ends) == 1; ended != cut {
				t.Fatalf("a read whose response was cut %t ended behind another's turn: %t", cut, ended)
			}
			run.crossingLock.release()
			if err := <-ends; !errors.Is(err, ErrConnectionPrivateContainer) {
				t.Fatalf("a read whose response was cut %t: %v", cut, err)
			}
			if run.crossingLock.take() != nil {
				t.Fatalf("a read whose response was cut %t left with the turn", cut)
			}
			run.crossingLock.release()
		})
	}
}

// An opening's container whose role says when it was first asked what its enclave reaches.
type testHarnessReachingContainer struct {
	*testHarnessOpeningContainer
	viewed chan struct{}
	once   sync.Once
}

// Tells the first look, then answers as the role does.
func (self *testHarnessReachingContainer) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	self.once.Do(func() { close(self.viewed) })
	return self.testHarnessOpeningContainer.crossingView(ctx)
}

// Two early reads of one response take turns at the crossing, and the one whose turn it is waits for the response. Where
// that is cut, or stops at its limit, both are let go before either is waited for, whichever has the turn, and the agent
// goes on.
func TestHarnessCrossingOfEarlyReadsEndsWithTheirResponse(t *testing.T) {
	for _, limit := range []bool{false, true} {
		_, role, _ := newTestHarnessCrossing(t)
		role.view.mode = EnclaveEgressAuto
		container := &testHarnessReachingContainer{viewed: make(chan struct{}),
			testHarnessOpeningContainer: &testHarnessOpeningContainer{view: role.view, before: func(string) {}}}
		diary := &harnessTestTool{name: "diary", execute: func(ctx context.Context, callId string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			if callId == "first" {
				// the second has the turn, and the first is waited for before it
				select {
				case <-container.viewed:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			call, _ := HarnessCallFromContext(ctx)
			if err := call.Run().Mark(ctx, HarnessMarkPrivate); err != nil {
				return nil, err
			}
			return &HarnessToolResult{Text: "the diary's page", Trust: HarnessToolTrusted}, nil
		}}
		entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
		entry.MaxOutput = 100
		router := newHarnessScriptedRouter(t, entry)
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
			harnessToolBash: harnessToolSpecs[harnessToolBash],
			"diary":         harnessTestSpec(&harnessLoopIndependentTool{HarnessTool: diary}, true, HarnessProfileEnclave),
		}, &HarnessArgs{Container: container})
		// a cut response is asked for again at once
		world.harness.settings.RetryBase = 0
		reads := harnessToolsCall([3]string{"first", "diary", `{}`}, [3]string{"second", "diary", `{}`})
		// its last two events are its usage and its end
		if usage := len(reads.events) - 2; limit {
			reads.events[usage].Usage.OutputTokens = uint64(entry.MaxOutput)
		} else {
			reads.events = append(reads.events[:usage], &InferEvent{Kind: InferEventError, Error: &InferError{Code: InferErrorEngineFailed, Message: "the stream was cut"}})
		}
		router.script(harnessToolsCall([3]string{"shell", harnessToolBash, `{"command":"true"}`}), reads, harnessTextCall("Done."))
		agent := world.agent(t, nil)
		events := harnessAmplifierPrompt(t, agent)
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded || len(router.made()) != 3 {
			t.Errorf("a response that stopped at its limit %t: the run ended %q after %d calls", limit, reason, len(router.made()))
		}
		select {
		case <-container.viewed:
		default:
			t.Error("no read came to the crossing before its response ended")
		}
		if marks, err := agent.Run().Marks(); err != nil || marks&HarnessMarkPrivate != 0 {
			t.Errorf("a read whose response was cut gave the run its mark: %v, %v", marks, err)
		}
	}
}

// A gate whose person never answers.
type harnessSilentGate struct{ asked chan struct{} }

// Tells that the person was asked, and waits for ctx.
func (self *harnessSilentGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	close(self.asked)
	<-ctx.Done()
	return ctx.Err()
}

// A crossing holds its agent while the person decides, so an ask they never answer ends at the run's deadline and the run
// ends then as they asked. Stopping the run ends it at once.
func TestHarnessCrossingEndsWithItsRun(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		device := newTestLaterDevice(t)
		agent, clock := device.agent, device.world.clock
		run, role, call := newTestHarnessBothMarks(t)
		gate := &harnessSilentGate{asked: make(chan struct{})}
		run.gate = gate
		fields, digest, err := harnessCrossingContext(testHarnessCrossingWork(t, run, role.view.guest))
		if err != nil {
			t.Fatal(err)
		}
		action, err := run.crossingCard(call, role.view, false, fields, digest)
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
		defer stop()
		ends := make(chan error, 1)
		go func() {
			_, err := run.authorizeHolding(ctx, agent, nil, func(context.Context) (*HarnessAuthorizeRequest, error) {
				return &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: action, PolicyRisk: SidecarRiskNormal,
					AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: &harnessCrossingEffect{action: action, view: role.view}}, nil
			})
			ends <- err
		}()
		select {
		case <-gate.asked:
		case err := <-ends:
			t.Fatalf("the person was not asked: %v", err)
		}
		due := agent.deadlineSnapshot(clock.Now()).Due
		if due.IsZero() {
			t.Fatal("the run has no deadline")
		}
		clock.Advance(due.Sub(clock.Now()) - time.Second)
		if len(ends) != 0 {
			t.Fatalf("the ask ended before the run's deadline: %v", <-ends)
		}
		want := errHarnessWaitRunLimit
		if stopped {
			stop()
			want = context.Canceled
		} else {
			clock.Advance(time.Second)
		}
		if err := <-ends; !errors.Is(err, want) || ctx.Err() == context.DeadlineExceeded {
			t.Fatalf("an ask nobody answered, its run stopped %t: %v", stopped, err)
		}
	}
}
