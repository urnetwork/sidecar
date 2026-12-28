//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The binder and the runs that the daemon's other networks hold (record_run_beside.go). Hooks open a run in the network
// of the folder's `.ur` alone, and every tool takes a network argument, so an agent whose run is in one network can read
// or act in another:
//
//	taint    what a tool, a web tool's hook or an attached session's content taints or marks reaches the other networks'
//	         runs above the caller too, each fsynced, failing the call where one can't be written
//	catch-up a run starts and goes on with the taint of those runs, inherited, as with that of its own network's. Where
//	         they can't be read, they read tainted
//	union    the gateway counts their taint and marks, and fails where they don't read
//	coverage a lapse, a gap and a changed config stay in their own network: a session that no hook has bound there says
//	         nothing of the run that another network holds
//
// A network that isn't a McpBesideNetwork stands alone.

package mcp

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
)

// A network that knows the runs of its daemon's other networks: *sidecar.Sidecar is one.
type McpBesideNetwork interface {
	// The other networks' runs whose harness is one of processes.
	RunsBeside(ctx context.Context, processes []sidecar.ProcessIdentity) ([]*sidecar.CallerRun, error)
}

var (
	_ McpBesideNetwork = (*sidecar.Sidecar)(nil)
	_ McpBesideNetwork = (*mcpSidecarNetwork)(nil)
)

// The runs above caller that the daemon's networks beside network hold.
func runsBeside(ctx context.Context, network sidecar.GatewayRunNetwork, caller mcpCallerProcess) ([]*sidecar.CallerRun, error) {
	host, ok := network.(McpBesideNetwork)
	if !ok || len(caller.ancestors) == 0 {
		return nil, nil
	}
	return host.RunsBeside(ctx, caller.ancestors)
}

// Taints each of runsBeside, fsynced. Every one is tried; the answer joins their failures.
func taintBeside(ctx context.Context, network sidecar.GatewayRunNetwork, caller mcpCallerProcess, reason sidecar.RunTaintReason) error {
	beside, err := runsBeside(ctx, network, caller)
	errs := []error{err}
	for _, run := range beside {
		errs = append(errs, run.Runs.Taint(ctx, run.RunId, reason))
	}
	return errors.Join(errs...)
}

// taintBeside with a mark.
func markBeside(ctx context.Context, network sidecar.GatewayRunNetwork, caller mcpCallerProcess, mark string) error {
	beside, err := runsBeside(ctx, network, caller)
	errs := []error{err}
	for _, run := range beside {
		errs = append(errs, run.Runs.Mark(ctx, run.RunId, mark))
	}
	return errors.Join(errs...)
}

// Whether one of runsBeside is tainted, and true where they don't read.
func besideTainted(ctx context.Context, network sidecar.GatewayRunNetwork, caller mcpCallerProcess) bool {
	beside, err := runsBeside(ctx, network, caller)
	return err != nil || slices.ContainsFunc(beside, func(run *sidecar.CallerRun) bool { return run.Runs.Tainted(run.RunId) })
}
