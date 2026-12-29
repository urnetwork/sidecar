//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The run of an agent outside this process that a Go app is held to (go_app_agent_outside.go): the refusals first, then
// what goes between the runs above the caller and the Go app.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The agent of a harness in process 60, whose shell runs process 70. Its network holds the run and hosts nothing beside
// that knows the harness.
type goAppOutsideTest struct {
	*testCallerNetworks
	agentId Id
}

func newGoAppOutsideTest(t *testing.T) *goAppOutsideTest {
	t.Helper()
	return &goAppOutsideTest{testCallerNetworks: newTestCallerNetworks(t), agentId: NewId()}
}

// The caller's words of its run, as process 70 of the harness gives them.
func (self *goAppOutsideTest) args() *GoAppOutsideRun {
	return &GoAppOutsideRun{RunId: self.runId, AgentId: self.agentId, AgentName: "coder", Tools: GoAppAgentToolNames(),
		Processes: []ProcessIdentity{{Pid: 70, StartMillis: 700}, {Pid: 60, StartMillis: 600}, {Pid: 10, StartMillis: 100}}}
}

func (self *goAppOutsideTest) agent(args *GoAppOutsideRun) *GoAppAgentRun {
	self.t.Helper()
	agent, err := self.other.GoAppAgentRun(self.t.Context(), args)
	if err != nil {
		self.t.Fatal(err)
	}
	return agent
}

// Starts a run of store's network in process pid.
func (self *goAppOutsideTest) runIn(store *RunStore, pid int, startMillis int64) Id {
	self.t.Helper()
	run := &RunFile{RunId: NewId(), Harness: "renamed", ProcessId: pid, ProcessStartMillis: startMillis}
	if err := store.Create(self.t.Context(), run); err != nil {
		self.t.Fatal(err)
	}
	return run.RunId
}

// Nothing is bound where the run, its agent or its process can't be told.
func TestGoAppOutsideRunRefusals(t *testing.T) {
	world := newGoAppOutsideTest(t)
	for name, change := range map[string]func(args *GoAppOutsideRun){
		"no run":                 func(args *GoAppOutsideRun) { args.RunId = Id{} },
		"no agent":               func(args *GoAppOutsideRun) { args.AgentId = Id{} },
		"an unknown run":         func(args *GoAppOutsideRun) { args.RunId = NewId() },
		"no process":             func(args *GoAppOutsideRun) { args.Processes = nil },
		"another harness":        func(args *GoAppOutsideRun) { args.Processes = []ProcessIdentity{{Pid: 10, StartMillis: 100}} },
		"the pid of another one": func(args *GoAppOutsideRun) { args.Processes = []ProcessIdentity{{Pid: 60, StartMillis: 601}} },
	} {
		args := world.args()
		change(args)
		if agent, err := world.other.GoAppAgentRun(t.Context(), args); agent != nil || !errors.Is(err, ErrDaemonGoAppsNoRun) {
			t.Errorf("%s: %+v, %v", name, agent, err)
		}
	}
	if agent, err := world.other.GoAppAgentRun(t.Context(), nil); agent != nil || !errors.Is(err, ErrDaemonGoAppsNoRun) {
		t.Errorf("no words of the run: %+v, %v", agent, err)
	}
	// a harness whose process no run file names, as a run that was made before its process was known
	if agent, err := world.other.GoAppAgentRun(t.Context(), func() *GoAppOutsideRun {
		args := world.args()
		args.RunId, args.Processes = world.runIn(world.runs, 0, 0), append(args.Processes, ProcessIdentity{})
		return args
	}()); agent != nil || !errors.Is(err, ErrDaemonGoAppsNoRun) {
		t.Errorf("a run of no process: %+v, %v", agent, err)
	}
}

// A run of another hosted network above the caller could be tainted without this network's gate seeing it.
func TestGoAppOutsideRunBesideAnotherNetwork(t *testing.T) {
	world := newGoAppOutsideTest(t)
	beside, err := world.asked.Runs()
	if err != nil {
		t.Fatal(err)
	}
	world.runIn(beside, 60, 600)
	if agent, err := world.other.GoAppAgentRun(t.Context(), world.args()); agent != nil || !errors.Is(err, ErrDaemonGoAppsNoRun) {
		t.Errorf("a run of two networks: %+v, %v", agent, err)
	}
}

// The agent has the tools that its caller gave it, and what its Go app reads taints and marks its run.
func TestGoAppOutsideRunSharesTaintAndMarks(t *testing.T) {
	world, ctx := newGoAppOutsideTest(t), t.Context()
	args := world.args()
	args.Tools = []string{"evs_read"}
	agent := world.agent(args)
	args.Tools[0] = "mail_send"
	if agent.Name != "coder" || !slices.Equal(agent.Tools, []string{"evs_read"}) || agent.Run.Id() != world.runId || agent.Run.Tainted() || agent.Over() != nil {
		t.Fatalf("the agent: %+v, tainted: %t, over: %v", agent, agent.Run.Tainted(), agent.Over())
	}
	if err := errors.Join(agent.Run.Taint(ctx, RunTaintUntrustedData), agent.Run.Mark(ctx, HarnessMarkPrivate)); err != nil {
		t.Fatal(err)
	}
	if run := world.run(); !run.Tainted || !slices.Contains(run.Marks, daemonContentPrivateMark) {
		t.Errorf("the harness's run: %+v", run)
	}
}

// A taint of a harness around the caller's counts for the Go app, whether it stood before or came later, and the gate
// judges by the nearest run.
func TestGoAppOutsideRunTakesTheTaintAbove(t *testing.T) {
	for _, before := range []bool{true, false} {
		world, ctx := newGoAppOutsideTest(t), t.Context()
		outer := world.runIn(world.runs, 10, 100)
		taint := func() {
			t.Helper()
			if err := world.runs.Taint(ctx, outer, RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		}
		if before {
			taint()
		}
		agent := world.agent(world.args())
		if !before {
			if agent.Run.Tainted() {
				t.Fatal("a clean run is tainted")
			}
			taint()
			if err := agent.Refusal(ctx, "mail_send"); err != nil {
				t.Fatal(err)
			}
		}
		if !agent.Run.Tainted() || !world.runs.Tainted(world.runId) {
			t.Errorf("tainted before the start: %t. The Go app's run: %t, the nearest one: %t", before, agent.Run.Tainted(), world.runs.Tainted(world.runId))
		}
	}
	// and what the Go app reads reaches the outer run too
	world, ctx := newGoAppOutsideTest(t), t.Context()
	outer := world.runIn(world.runs, 10, 100)
	if err := world.agent(world.args()).Run.Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if !world.runs.Tainted(outer) || !world.runs.Tainted(world.runId) {
		t.Errorf("after the Go app read: the outer run %t, the nearest %t", world.runs.Tainted(outer), world.runs.Tainted(world.runId))
	}
}

// A connected service's limited_use data stays out of a harness whose model calls don't pass the gateway, and leaves no
// mark behind.
func TestGoAppOutsideRunRefusesLimitedUse(t *testing.T) {
	world := newGoAppOutsideTest(t)
	agent := world.agent(world.args())
	if err := agent.Run.Mark(context.Background(), HarnessMarkLimitedUse); !errors.Is(err, errGoAppAgentServiceModel) {
		t.Errorf("limited_use data without a handle at the gateway: %v", err)
	}
	if run := world.run(); slices.Contains(run.Marks, RunMarkLimitedUse) {
		t.Errorf("the refused mark stands: %+v", run)
	}
}

// The Go app's agent is over once its session is, or its harness's process, also where another one has its pid.
func TestGoAppOutsideRunEnds(t *testing.T) {
	world := newGoAppOutsideTest(t)
	ended := false
	args := world.args()
	args.Ended = func() bool { return ended }
	bySession, byProcess := world.agent(args), world.agent(world.args())
	if err := errors.Join(bySession.Over(), byProcess.Over()); err != nil {
		t.Fatal(err)
	}
	ended = true
	if err := bySession.Over(); !errors.Is(err, ErrDaemonGoAppsNoRun) {
		t.Errorf("a session that ended: %v", err)
	}
	world.table.add(60, 10, 900, "zsh")
	if err := byProcess.Over(); !errors.Is(err, ErrDaemonGoAppsNoRun) {
		t.Errorf("another program with the harness's pid: %v", err)
	}
	delete(world.table.testProcessTable, 60)
	if err := byProcess.Over(); !errors.Is(err, ErrDaemonGoAppsNoRun) {
		t.Errorf("a harness that is gone: %v", err)
	}
}
