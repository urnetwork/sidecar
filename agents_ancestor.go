//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The run a ur agents command's ancestry binds (DESIGN-COMPUTE §16.3's 24 row: "ur agents send, broadcast and reply when
// their process ancestry binds a tainted run"; §20.7's person in a thread; SKILL-M13-01): the network's runs whose
// harness process is among the command's ancestors, read as TaintAncestorRuns reads them (record_run_ancestor.go), so
// the daemon files kind 24 for such a command's send to another member, as the run's own agent_send would be.
//
// On the desktop legs, as record_run_ancestor.go.

package sidecar

import (
	"context"
	"slices"
)

// What a command's ancestry binds: the first tainted run among its ancestors' runs, its reasons, else none.
type AgentsAncestorRun struct {
	// A run of the network is among the ancestors.
	Bound bool
	// All verified ancestor runs. Each must be eligible on an attached task.
	Runs []Id
	// One of them is tainted: the first such, by run id, and its reasons.
	Tainted      bool
	RunId        Id
	TaintReasons []RunTaintReason
}

// The runs pid's ancestry binds (see the file header); a pid whose ancestry cannot be read binds none and reads
// tainted, since the command's run cannot be told.
func (self *Sidecar) AgentsAncestorRun(ctx context.Context, pid int) (*AgentsAncestorRun, error) {
	runs, err := self.Runs()
	if err != nil {
		return nil, err
	}
	ancestors, err := toldProcessAncestors(ctx, self.settings.Ingest.processTable(), pid, self.settings.Ingest.AncestorDepthCount)
	if err != nil {
		return &AgentsAncestorRun{Tainted: true}, nil
	}
	identities := []ProcessIdentity{}
	for _, ancestor := range ancestors {
		identities = append(identities, ancestor.Identity)
	}
	files, err := runs.List(ctx)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a *RunFile, b *RunFile) int { return a.RunId.Cmp(b.RunId) })
	bound := &AgentsAncestorRun{}
	for _, file := range files {
		process := ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		if !process.Known() || !slices.Contains(identities, process) {
			continue
		}
		bound.Bound = true
		bound.Runs = append(bound.Runs, file.RunId)
		if (file.Tainted || runs.TaintRecorded(file.RunId)) && !bound.Tainted {
			bound.Tainted, bound.RunId, bound.TaintReasons = true, file.RunId, slices.Clone(file.TaintReasons)
		}
	}
	if !bound.Bound && agentRunUntold(ctx, ancestors) != nil {
		return &AgentsAncestorRun{Tainted: true}, nil
	}
	return bound, nil
}
