//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What the Harness's own look around a container leaves of a run's private reads.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An enclave whose container holds a repository. With no view its role has no evidence to give, so a run that would have
// to cross between its person's private data and the container is always refused.
type testHarnessOpeningContainer struct {
	view *harnessCrossingView
	// Called with each command before it runs.
	before func(command string)

	stateLock sync.Mutex
	commands  []string
}

// Marks this container as a repository's (harness_environment.go).
func (self *testHarnessOpeningContainer) Plan() *EnclaveContainerPlan { return nil }

// See harnessCrossingRole.
func (self *testHarnessOpeningContainer) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	return self.view, ctx.Err()
}

// Every command ends at once, and the look around finds nothing to test.
func (self *testHarnessOpeningContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	command := spec.Argv[len(spec.Argv)-1]
	self.before(command)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.commands = append(self.commands, command)
	}()
	if command == harnessEnvironmentProbe {
		fmt.Fprint(spec.Stdout, "unknown\nLinux\n")
	}
	process := &testHarnessBashProcess{exited: make(chan struct{})}
	process.exit(0)
	return process, nil
}

// The commands that ran beside the look around, or with it.
func (self *testHarnessOpeningContainer) ran(probes bool) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.commands), func(command string) bool { return !probes && command == harnessEnvironmentProbe })
}

// An enclave agent holding a shell and a diary, whose every read gives the private mark.
func newTestHarnessOpening(t *testing.T) (*harnessScriptedRouter, *testHarnessOpeningContainer, HarnessAgent) {
	t.Helper()
	container := &testHarnessOpeningContainer{before: func(string) {}}
	diary := &harnessTestTool{name: "diary", execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		if err := call.Run().Mark(ctx, HarnessMarkPrivate); err != nil {
			return nil, err
		}
		return &HarnessToolResult{Text: "the diary's page", Trust: HarnessToolTrusted}, nil
	}}
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		harnessToolBash: harnessToolSpecs[harnessToolBash],
		"diary":         harnessTestSpec(diary, true, HarnessProfileEnclave),
	}, &HarnessArgs{Container: container})
	return router, container, world.agent(t, nil)
}

// What the model read in one of its requests.
func testHarnessOpeningRead(t *testing.T, router *harnessScriptedRouter, index int) string {
	t.Helper()
	calls := router.made()
	if len(calls) <= index {
		t.Fatalf("%d model calls, want one at %d", len(calls), index)
	}
	read, err := json.Marshal(calls[index])
	if err != nil {
		t.Fatal(err)
	}
	return string(read)
}

// ENC-3, DESIGN-COMPUTE 7.8 and 31.9. The Harness looks around the container as a prompt opens. That is no use of the
// container by the agent, so its first private read needs no crossing, and its first command after one does. An agent
// that ran a command first reads nothing private.
func TestHarnessOpeningKeepsPrivateReads(t *testing.T) {
	const refused = "private_container"
	diary, shell := [3]string{"page", "diary", `{}`}, [3]string{"shell", harnessToolBash, `{"command":"true"}`}
	// its crossing is decided before it is a job, so what it answers is the refusal and no job
	aside := [3]string{"shell", harnessToolBash, `{"command":"true","background":true}`}
	for _, test := range []struct {
		name  string
		first [3]string
		then  [3]string
		// Whether the container ran a command of the agent's, and the run took the private mark.
		commanded bool
		private   bool
	}{
		{name: "diary, then a command", first: diary, then: shell, private: true},
		{name: "diary, then a command in the background", first: diary, then: aside, private: true},
		{name: "a command, then the diary", first: shell, then: diary, commanded: true},
	} {
		func() {
			defer nameTestCase(t, test.name)()
			router, container, agent := newTestHarnessOpening(t)
			run := agent.Run()
			var opening []RunTaintReason
			container.before = func(command string) {
				if command == harnessEnvironmentProbe {
					opening = run.TaintReasons()
				}
			}
			router.script(harnessToolsCall(test.first), harnessToolsCall(test.then), harnessTextCall("Done."))
			harnessAmplifierPrompt(t, agent)
			if !slices.Equal(opening, []RunTaintReason{RunTaintUntrustedData}) {
				t.Errorf("the run was tainted by %v before the container was looked at", opening)
			}
			if read := testHarnessOpeningRead(t, router, 0); !strings.Contains(read, "Enclave environment") {
				t.Error("the first request holds no environment")
			}
			if read := testHarnessOpeningRead(t, router, 1); strings.Contains(read, refused) || strings.Contains(read, "the diary's page") != test.private {
				t.Errorf("the first call answered in %s", read)
			}
			if read := testHarnessOpeningRead(t, router, 2); !strings.Contains(read, refused) {
				t.Errorf("the second call was not refused in %s", read)
			}
			jobCount := func() int {
				jobs := &agent.(*harnessAgent).jobs
				jobs.stateLock.Lock()
				defer jobs.stateLock.Unlock()
				return len(jobs.idJobs)
			}()
			if jobCount != 0 {
				t.Errorf("%d of the calls became jobs", jobCount)
			}
			commanded := len(container.ran(false)) != 0
			marks, err := run.Marks()
			if err != nil || commanded != test.commanded || (marks&HarnessMarkPrivate != 0) != test.private {
				t.Errorf("the container ran the agent's command: %t, the run is private: %t, %v", commanded, marks&HarnessMarkPrivate != 0, err)
			}
		}()
	}
}

// A run that starts with something private in it, as one a private run launched does, is never looked around for, which
// would make it the container's and end its private reads.
func TestHarnessOpeningLeavesPrivateRunAlone(t *testing.T) {
	router, container, agent := newTestHarnessOpening(t)
	if err := agent.Run().Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	router.script(harnessToolsCall([3]string{"page", "diary", `{}`}), harnessTextCall("Done."))
	harnessAmplifierPrompt(t, agent)
	if ran := container.ran(true); len(ran) != 0 || slices.Contains(agent.Run().TaintReasons(), harnessContainerTaint) {
		t.Errorf("a private run started %q, tainted by %v", ran, agent.Run().TaintReasons())
	}
	if read := testHarnessOpeningRead(t, router, 1); !strings.Contains(read, "the diary's page") {
		t.Errorf("the private run's own read answered in %s", read)
	}
}

// The checkout fixture behind a role, which has no evidence to give without a view.
type testHarnessOpeningCheckout struct {
	*testDeadlineCheckout
	view *harnessCrossingView
}

// See harnessCrossingRole.
func (self *testHarnessOpeningCheckout) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	return self.view, ctx.Err()
}

// ENC-3. The checkout pinned as a prompt opens makes no run the container's either. A run that read something private and
// never ran a command changed no file there: its later prompts pin nothing, and its delivery isn't refused for files no
// command may look at. One that ran a command first is still held to its checks.
func TestHarnessOpeningCheckoutPrivateRun(t *testing.T) {
	container := &testHarnessOpeningCheckout{testDeadlineCheckout: &testDeadlineCheckout{tree: strings.Repeat("c", 40)}}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		harnessToolBash:   harnessToolSpecs[harnessToolBash],
	}, &HarnessArgs{Container: container})
	open := func() *harnessAgent {
		t.Helper()
		agent := world.agent(t, nil).(*harnessAgent)
		agent.enclaveDir = harnessAttemptSource
		agent.startDeadline(&harnessInput{requested: world.clock.Now()})
		agent.startAmplifier()
		if err := agent.freezeCheckout(t.Context()); err != nil || agent.delivery.checkout == nil {
			t.Fatalf("pin the checkout: %v", err)
		}
		if reasons := agent.run.TaintReasons(); !slices.Equal(reasons, []RunTaintReason{RunTaintUntrustedData}) {
			t.Fatalf("pinning the checkout tainted the run by %v", reasons)
		}
		return agent
	}
	reader := open()
	if err := reader.run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatalf("a private read after the checkout was pinned: %v", err)
	}
	ran := len(container.commands)
	if checks := reader.deliveryChecks(t.Context(), "It is on Friday."); checks.status == "failed" {
		t.Errorf("a run that only read is refused delivery: %+v", checks)
	}
	if err := reader.freezeCheckout(t.Context()); err != nil || reader.delivery.checkout != nil {
		t.Errorf("the private run's next prompt pins %v, %v", reader.delivery.checkout, err)
	}
	if len(container.commands) != ran || slices.Contains(reader.run.TaintReasons(), harnessContainerTaint) {
		t.Errorf("a private run started %q", container.commands[ran:])
	}

	builder := open()
	// its enclave reaches nothing at first, so it holds both
	container.view = &harnessCrossingView{owner: &Sidecar{}, guest: NewId(), sponsor: NewId(), mode: EnclaveEgressNone, pin: &bridge.AuthPin{},
		enclave: &protocol.EnclaveFields{EnclaveId: NewId().Bytes(), Name: "studio", Provider: "ur", Shape: "cpu-1", Incarnation: 2}}
	if err := builder.run.Taint(t.Context(), harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	if err := builder.run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	container.view = nil
	if checks := builder.deliveryChecks(t.Context(), "It is built."); checks.status != "failed" {
		t.Errorf("a run that used the container delivers unchecked: %+v", checks)
	}
}
