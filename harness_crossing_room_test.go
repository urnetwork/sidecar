//go:build !ios_extension && !sidecar_http && !js && (!linux || !ur_enclave || sidecar_testhooks)

package sidecar

// The crossings of harness_crossing_ahead_test.go whose agent has a workspace beside a made-up container. A release
// enclave gives an agent none without its measured container (harness_tool_files_roleless.go).

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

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
