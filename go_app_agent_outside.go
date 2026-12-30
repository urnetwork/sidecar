//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension)) && !sidecar_http && !ios_extension

// The run of an agent in a harness outside this process, as a Go app of its is held to it (go_apps_agent.go): by ur in the
// agent's shell (go_app_daemon.go), and by the MCP tools go_build and go_run.
//
//	taint and marks  reach every run above the caller, and any one's counts for the Go app. The gate judges the nearest
//	                 run, so that one takes over the others' taint first
//	limited_use      a harness whose model calls pass no run handle at the gateway can't be held to it, so its Go app is
//	                 refused such data, as an MCP result is
//	the end          the harness's process is gone, or whatever else the caller says
//	two networks     a run of another network above the caller could be tainted but not marked for the gate there, so
//	                 nothing is built or run then
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// An agent's shell or session whose run, or whose agent, can't be told, so nothing can be bound to it.
var ErrDaemonGoAppsNoRun = errors.New("goapps: under a harness, a build and a run are its agent's: name the agent with --agent or " +
	"the project's .ur, in a session that ur knows")

var errGoAppAgentServiceModel = goAppRefusal(GoAppRefusedNotAllowed, "service_model: this holds a connected service's limited_use data, and "+
	"this harness's model calls don't all pass URnetwork's gateway", nil)

// What a caller knows of the run that it builds or runs a Go app in.
type GoAppOutsideRun struct {
	// the nearest run above the caller
	RunId     Id
	AgentId   Id
	AgentName string
	// the caller's own process or its harness's, and those above it
	Processes []ProcessIdentity
	// the agent's own tools
	Tools []string
	// Whether the caller's session is over. Nil where its harness's end says so
	Ended func() bool
}

// The runs above a caller as one.
type goAppOutsideRuns struct {
	*harnessCommandRuns
	// whether the harness's model calls are held to limited_use
	held func() (bool, error)
}

// Marks every run above the caller, but refuses what its harness's models can't be kept from.
func (self *goAppOutsideRuns) Mark(ctx context.Context, runId Id, mark string) error {
	if mark == RunMarkLimitedUse {
		if held, err := self.held(); err != nil || !held {
			return errGoAppAgentServiceModel
		}
	}
	return self.harnessCommandRuns.Mark(ctx, runId, mark)
}

// The run of an agent in a harness outside this process, for a Go app of its. ErrDaemonGoAppsNoRun where no run can be told.
func (self *Sidecar) GoAppAgentRun(ctx context.Context, args *GoAppOutsideRun) (*GoAppAgentRun, error) {
	if args == nil || args.RunId == (Id{}) || args.AgentId == (Id{}) {
		return nil, ErrDaemonGoAppsNoRun
	}
	runs, err := self.Runs()
	if err != nil {
		return nil, err
	}
	file, err := runs.Get(args.RunId)
	if err != nil {
		return nil, errors.Join(ErrDaemonGoAppsNoRun, err)
	}
	harness := ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
	if !harness.Known() || !slices.Contains(args.Processes, harness) {
		return nil, ErrDaemonGoAppsNoRun
	}
	if beside, err := self.RunsBeside(ctx, args.Processes); err != nil || 0 < len(beside) {
		return nil, errors.Join(ErrDaemonGoAppsNoRun, err)
	}
	processes := []runProcess{}
	for _, process := range args.Processes {
		if process.Known() {
			processes = append(processes, runProcess{processId: process.Pid, startMillis: process.StartMillis})
		}
	}
	above, err := runs.processRuns(ctx, processes)
	if err != nil {
		return nil, err
	}
	bound := &harnessCommandRuns{HarnessRunStore: runs, ids: append([]Id{args.RunId}, slices.DeleteFunc(above, func(runId Id) bool { return runId == args.RunId })...)}
	store := &goAppOutsideRuns{harnessCommandRuns: bound, held: func() (bool, error) {
		gateway, ok := any(self).(interface {
			GatewayRunHandleHeld(process ProcessIdentity) (bool, error)
		})
		if !ok {
			return false, nil
		}
		return gateway.GatewayRunHandleHeld(harness)
	}}
	approvals, err := newHarnessGateApprovals(self)
	if err != nil {
		approvals = nil
	}
	run, err := NewHarnessRun(ctx, &HarnessRunArgs{RunId: args.RunId, AgentId: args.AgentId, Runs: store, Gate: self, Approvals: approvals})
	if err != nil {
		return nil, errors.Join(ErrDaemonGoAppsNoRun, err)
	}
	table := self.settings.Ingest.processTable()
	agent := &GoAppAgentRun{Run: run, Name: args.AgentName, Tools: slices.Clone(args.Tools)}
	agent.Over = func() error {
		if args.Ended != nil && args.Ended() {
			return ErrDaemonGoAppsNoRun
		}
		if info, err := table.Process(harness.Pid); err != nil || info.Identity != harness {
			return errors.Join(ErrDaemonGoAppsNoRun, err)
		}
		return nil
	}
	agent.Refusal = func(ctx context.Context, tool string) error {
		if !run.Tainted() || runs.Tainted(args.RunId) {
			return nil
		}
		// a run above it was tainted, which the gate doesn't see
		return runs.Taint(ctx, args.RunId, RunTaintUntrustedData)
	}
	if err := agent.Refusal(ctx, ""); err != nil {
		return nil, err
	}
	return agent, nil
}
