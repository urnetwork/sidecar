//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The runs above a caller, whichever of a daemon's networks they are in. A computer can host several networks, and an
// agent whose run is in one of them can have `ur` read or write in another. It is none the less an agent there, and what
// it reads there taints and marks its run. So the three questions that the daemon's methods ask of a caller's process
// ask every hosted network, through whichever Sidecar and in whichever context they are asked:
//
//	Sidecar.HarnessAncestor    whether an agent calls
//	Sidecar.TaintAncestorRuns  taints the runs above the caller
//	Sidecar.MarkAncestorRuns   marks them
//
// The MCP server binds its sessions and hooks to runs itself, and asks RunsBeside for the other networks'.
//
// The daemon tells each Sidecar of the others as it takes one on or lets one go. A Sidecar that no daemon hosts, a
// phone's or a page's, stands alone. TestCallersRunsAreAskedForInOnePlace holds every other look for a caller's runs to
// a list with its reason.

package sidecar

import (
	"context"
	"fmt"
)

// A run that stands above a caller, in its own network's store.
type CallerRun struct {
	Hosted *Sidecar
	Runs   *RunStore
	RunId  Id
}

// Another hosted network whose keys are lost, so that an agent's runs there can be neither told nor tainted. It names the
// one to mend.
type NetworkKeysLostError struct {
	NetworkId Id
	Err       error
}

// See error.
func (self *NetworkKeysLostError) Error() string {
	return fmt.Sprintf("this computer's keys for the network %s are lost, so an agent's reading can't be noted there: %s", self.NetworkId, self.Err)
}

// The refusal beneath, where one is.
func (self *NetworkKeysLostError) Unwrap() error {
	return self.Err
}

// Tells each hosted Sidecar of the others. One that left keeps its last list, for the calls still under way. With
// stateLock held.
func (self *Daemon) tellHostedWithLock() {
	for _, sidecar := range self.networkIdSidecars {
		beside := []*Sidecar{}
		for _, other := range self.networkIdSidecars {
			// one without a store keeps no runs
			if other != sidecar && other.instance != nil {
				beside = append(beside, other)
			}
		}
		sidecar.hostedBeside.Store(&beside)
	}
}

// The Sidecars that the same daemon hosts for other networks.
func (self *Sidecar) besideSidecars() []*Sidecar {
	if beside := self.hostedBeside.Load(); beside != nil {
		return *beside
	}
	return nil
}

// The runs of the other hosted networks whose harness is one of ancestors, as toldProcessAncestors answers them. While
// another network's keys are lost, or its keychain doesn't open, nobody can tell or taint its runs, so an agent's call
// fails, with NetworkKeysLostError for lost keys, and a person's goes on (HarnessAncestorOrNamed).
func (self *Sidecar) besideRuns(ctx context.Context, ancestors []*ProcessInfo) ([]*CallerRun, error) {
	return self.besideRunsOf(ctx, ancestorRunProcesses(ancestors), func() bool { return agentAbove(ctx, ancestors) })
}

// The runs of the other hosted networks whose harness is one of processes, an agent's own and those above it, for a
// caller that keeps them itself. NetworkKeysLostError while another network's keys are lost.
func (self *Sidecar) RunsBeside(ctx context.Context, processes []ProcessIdentity) ([]*CallerRun, error) {
	known := []runProcess{}
	for _, process := range processes {
		if process.Known() {
			known = append(known, runProcess{processId: process.Pid, startMillis: process.StartMillis})
		}
	}
	return self.besideRunsOf(ctx, known, func() bool { return true })
}

// The runs that the processes belong to in the person's other networks on this computer.
func (self *Sidecar) besideRunsOf(ctx context.Context, processes []runProcess, isAgent func() bool) ([]*CallerRun, error) {
	bound := []*CallerRun{}
	for _, other := range self.besideSidecars() {
		runs, err := other.Runs()
		runIds := []Id{}
		if err == nil {
			runIds, err = runs.processRuns(ctx, processes)
		}
		if err != nil {
			if !other.lostKeys(err) && !other.RunsUnreadable(err) {
				return nil, err
			}
			if !isAgent() {
				continue
			}
			if !other.lostKeys(err) {
				return nil, err
			}
			lost := &NetworkKeysLostError{Err: err}
			if networkId := other.knownNetworkId(); networkId != nil {
				lost.NetworkId = *networkId
			}
			return nil, lost
		}
		for _, runId := range runIds {
			bound = append(bound, &CallerRun{Hosted: other, Runs: runs, RunId: runId})
		}
	}
	return bound, nil
}

// besideRuns of the process pid.
func (self *Sidecar) callerRunsBeside(ctx context.Context, pid int) ([]*CallerRun, error) {
	if len(self.besideSidecars()) == 0 {
		return nil, nil
	}
	ancestors, err := toldProcessAncestors(ctx, self.settings.Ingest.processTable(), pid, self.settings.Ingest.AncestorDepthCount)
	if err != nil {
		return nil, err
	}
	return self.besideRuns(ctx, ancestors)
}
