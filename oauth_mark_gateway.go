//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Whether a harness process's model calls pass the gateway (DESIGN-COMPUTE §25.10's Over MCP, §8.9; CONN-M13-07): the
// one question MCP asks before a limited_use service's result, or anything carrying the mark, leaves the daemon for an
// external harness, whose own model has no router in its path unless its calls carry a run handle. The daemon asks the
// same for ur in a harness's shell, whose output the same model reads: a calendar (calendar_daemon.go), a file
// (daemon_content_guard.go) and ur rg (daemon_rg.go). Only the desktop legs run the gateway, so only they answer.

package sidecar

import (
	"context"
	"errors"
)

// What a program below a harness gets in place of data with the limited_use mark, where that harness's model calls aren't
// checked against it.
var ErrShellServiceModel = errors.New("service_model: this holds a connected service's limited_use data, which reaches only a harness whose " +
	"model calls pass the ur gateway. Run ur status in your own terminal for the command that sets this harness to the gateway")

// Refuses, with ErrShellServiceModel, data with the limited_use mark to the program pid where a harness stands above it
// that holds no run handle at its network's gateway, or that has no run to mark. Nil for a person's own program. Whoever
// asks marks the runs next (MarkAncestorRuns).
func (self *Sidecar) AncestorRunsHeld(ctx context.Context, pid int) error {
	ancestors, err := toldProcessAncestors(ctx, self.settings.Ingest.processTable(), pid, self.settings.Ingest.AncestorDepthCount)
	if err != nil {
		return err
	}
	beside, err := self.besideRuns(ctx, ancestors)
	if err != nil {
		return err
	}
	processes := ancestorRunProcesses(ancestors)
	known, err := self.processRunsHeld(ctx, processes)
	if err != nil {
		return err
	}
	for _, run := range beside {
		if _, err := run.Hosted.processRunsHeld(ctx, processes); err != nil {
			return err
		}
	}
	if !known && len(beside) == 0 && self.HarnessAncestor(ctx, pid) {
		return ErrShellServiceModel
	}
	return nil
}

// Whether a run of this network is of one of processes. ErrShellServiceModel where one of those that have a run holds no
// run handle at this network's gateway.
func (self *Sidecar) processRunsHeld(ctx context.Context, processes []runProcess) (known bool, err error) {
	runs, err := self.Runs()
	if err != nil {
		return false, err
	}
	for _, process := range processes {
		runIds, err := runs.processRuns(ctx, []runProcess{process})
		if err != nil {
			return false, err
		}
		if len(runIds) == 0 {
			continue
		}
		known = true
		if held, err := self.GatewayRunHandleHeld(ProcessIdentity{Pid: process.processId, StartMillis: process.startMillis}); err != nil || !held {
			return true, errors.Join(ErrShellServiceModel, err)
		}
	}
	return known, nil
}

// Whether process holds a run handle at this network's gateway (§8.9): a live token of a standing grant whose handle is
// that process, by pid and start time, minted by its credential command or `ur gateway run`, so the router checks each
// of its model calls against the union of the marks of its runs and of those above it before the call leaves. An
// unknown process holds none. An error where the grants do not read, which a caller takes as none.
func (self *Sidecar) GatewayRunHandleHeld(process ProcessIdentity) (bool, error) {
	if !process.Known() {
		return false, nil
	}
	store, err := self.GatewayGrants()
	if err != nil {
		return false, err
	}
	return gatewayRunHandleHeld(store, process)
}

// Whether a live token of a standing grant of store's names process as its run handle.
func gatewayRunHandleHeld(store *GatewayGrantStore, process ProcessIdentity) (bool, error) {
	if !process.Known() {
		return false, nil
	}
	views, err := store.Views(Id{})
	if err != nil {
		return false, err
	}
	for _, view := range views {
		handles, err := store.Handles(view.Grant.GrantId)
		if err != nil {
			return false, err
		}
		for _, handle := range handles {
			if handle.Process == process {
				return true, nil
			}
		}
	}
	return false, nil
}
