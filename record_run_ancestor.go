//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The run rules' half in the root (§16.6's taint row, §16.7; plan-MCP-taint-new-session): what the daemon's run binder
// (mcp/hook_bind.go) reads of the run files, and the taint a control-mode caller's ancestry carries to them. A read of
// untrusted data by a ur command an agent's shell runs taints every run whose harness process is among that command's
// ancestors, fsynced, before the command's answer (Sidecar.TaintAncestorRuns), so a harness cannot launder taint by
// reading through a shell rather than MCP. A command with no harness among its ancestors, an app's or one a person
// typed, binds no run and taints none (§16.6: a nil run id means no harness at all).

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// Every run file that reads, for the binder's index; a file that does not read is passed over, and reads tainted by
// Tainted all the same. ErrSidecarStoreLocked while Locked.
func (self *RunStore) List(ctx context.Context) ([]*RunFile, error) {
	return self.readableRuns(ctx)
}

// Whether this store holds a taint for runId, in memory or in its file. Unlike Tainted, a run with neither answers
// false: the binder carries an unbound session's own taint to the runs it joins, never the taint an unknown id reads
// with.
func (self *RunStore) TaintRecorded(runId Id) bool {
	if tainted, _ := self.taintedInMemory(runId); tainted {
		return true
	}
	run, err := self.Get(runId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false
	}
	return err != nil || run.Tainted
}

// Moves a run to the harness process now running it, as a resume in a new process does (§16.7's rejoin), so the
// ancestry rules find it there.
func (self *RunStore) SetProcess(ctx context.Context, runId Id, process ProcessIdentity) error {
	return self.update(ctx, runId, func(run *RunFile) {
		run.ProcessId = process.Pid
		run.ProcessStartMillis = process.StartMillis
	})
}

// Notes the version a run's harness gave of itself. One the file already names is not written again.
func (self *RunStore) SetHarnessVersion(ctx context.Context, runId Id, version string) error {
	if run, err := self.Get(runId); err == nil && run.HarnessVersion == version {
		return nil
	}
	return self.update(ctx, runId, func(run *RunFile) { run.HarnessVersion = version })
}

// Taints, fsynced, every run whose harness process is an ancestor of pid, of this network and of each other that the
// daemon hosts (record_run_beside.go): what a control-mode read of untrusted data runs before it answers (§16.6's taint
// row, "by a ur command whose process ancestry binds it to the run"), failing that read when a taint fails. A caller
// whose process has ended, or whose ancestry reads in part alone, fails it too (ErrProcessUnknown,
// ErrProcessAncestryUntold): a run may be above what reads, and a program can connect, leave the connection to another
// and end. A command that ended early loses an answer nobody reads.
func (self *Sidecar) TaintAncestorRuns(ctx context.Context, pid int) error {
	return self.eachAncestorRun(ctx, pid, func(runs *RunStore, runId Id) error {
		return runs.Taint(ctx, runId, RunTaintUntrustedData)
	})
}

// Gives every run that TaintAncestorRuns would taint the mark, fsynced (RunStore.Mark): what a control-mode read of
// private data or of a limited_use service's runs before it answers (DESIGN-COMPUTE §7.8, §25.10), failing that read
// when a mark fails. It reads the ancestry as TaintAncestorRuns does.
func (self *Sidecar) MarkAncestorRuns(ctx context.Context, pid int, mark string) error {
	return self.eachAncestorRun(ctx, pid, func(runs *RunStore, runId Id) error {
		return runs.Mark(ctx, runId, mark)
	})
}

// Applies apply to every run whose harness process is an ancestor of pid, of any hosted network.
func (self *Sidecar) eachAncestorRun(ctx context.Context, pid int, apply func(runs *RunStore, runId Id) error) error {
	runs, err := self.Runs()
	if err != nil {
		return err
	}
	return ancestorRunsBesideOn(ctx, runs, self.settings.Ingest.processTable(), self.settings.Ingest, pid, self.besideRuns, apply)
}

// TaintAncestorRuns on a run store and a process table.
func taintAncestorRunsOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) error {
	return ancestorRunsOn(ctx, runs, table, ingest, pid, func(runId Id) error {
		return runs.Taint(ctx, runId, RunTaintUntrustedData)
	})
}

// TaintAncestorRuns for a caller whose ancestors were read before, though its process has ended since: whoever holds
// them by their start times taints no other process's runs.
func (self *Sidecar) taintProcessRuns(ctx context.Context, processes []runProcess) error {
	runs, err := self.Runs()
	if err != nil {
		return err
	}
	return processRunsOn(ctx, runs, processes, func(runId Id) error {
		return runs.Taint(ctx, runId, RunTaintUntrustedData)
	})
}

// MarkAncestorRuns for the same.
func (self *Sidecar) markProcessRuns(ctx context.Context, processes []runProcess, mark string) error {
	runs, err := self.Runs()
	if err != nil {
		return err
	}
	return processRunsOn(ctx, runs, processes, func(runId Id) error {
		return runs.Mark(ctx, runId, mark)
	})
}

// Whether a run is known whose harness is one of processes, whether one of those is tainted, and whether one carries the
// limited_use mark: what a push from below it says of itself. All three where the runs do not read.
func (self *Sidecar) processRunsProvenance(ctx context.Context, processes []runProcess) (known bool, tainted bool, limitedUse bool) {
	runs, err := self.Runs()
	if err != nil {
		return true, true, true
	}
	runIds, err := runs.processRuns(ctx, processes)
	if err != nil {
		return true, true, true
	}
	for _, runId := range runIds {
		marks, err := runs.Marks(runId)
		tainted = tainted || runs.Tainted(runId)
		limitedUse = limitedUse || err != nil || slices.Contains(marks, RunMarkLimitedUse)
	}
	return 0 < len(runIds), tainted, limitedUse
}

// Applies apply to every run of runs whose harness process is an ancestor of pid in table, joining what fails;
// ErrProcessUnknown where pid does not read, and ErrProcessAncestryUntold where the programs above it do not.
func ancestorRunsOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int, apply func(runId Id) error) error {
	return ancestorRunsBesideOn(ctx, runs, table, ingest, pid, nil, func(_ *RunStore, runId Id) error { return apply(runId) })
}

// ancestorRunsOn with the runs that beside finds in other networks, nil for none.
func ancestorRunsBesideOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int,
	beside func(ctx context.Context, ancestors []*ProcessInfo) ([]*CallerRun, error), apply func(runs *RunStore, runId Id) error) error {
	ancestors, err := toldProcessAncestors(ctx, table, pid, ingest.AncestorDepthCount)
	if err != nil {
		// a run may be above what reads, and the caller is given nothing that had to taint it
		return err
	}
	bound := []*CallerRun{}
	if beside != nil {
		if bound, err = beside(ctx, ancestors); err != nil {
			return err
		}
	}
	known := 0 < len(bound)
	errs := []error{processRunsOn(ctx, runs, ancestorRunProcesses(ancestors), func(runId Id) error {
		known = true
		return apply(runs, runId)
	})}
	for _, run := range bound {
		errs = append(errs, apply(run.Runs, run.RunId))
	}
	if err := errors.Join(errs...); err != nil || known {
		return err
	}
	return agentRunUntold(ctx, ancestors)
}

// The ancestors a run file can name, by pid and start time.
func ancestorRunProcesses(ancestors []*ProcessInfo) []runProcess {
	processes := []runProcess{}
	for _, ancestor := range ancestors {
		if ancestor.Identity.Known() {
			processes = append(processes, runProcess{processId: ancestor.Identity.Pid, startMillis: ancestor.Identity.StartMillis})
		}
	}
	return processes
}

// Applies apply to every run of runs whose harness is one of processes, joining what fails.
func processRunsOn(ctx context.Context, runs *RunStore, processes []runProcess, apply func(runId Id) error) error {
	runIds, err := runs.processRuns(ctx, processes)
	if err != nil {
		return err
	}
	errs := []error{}
	for _, runId := range runIds {
		errs = append(errs, apply(runId))
	}
	return errors.Join(errs...)
}
