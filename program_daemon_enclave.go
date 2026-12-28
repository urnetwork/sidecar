//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// An explicit enclave target in program.run needs a live, approved
// human control on its original enrollment up to dispatch (QD-2139).
package sidecar

import (
	"context"
	"encoding/json"
)

// Check the unmodified wire object as well as the ordinary typed
// parameters. Neither a null target nor two spellings can become a
// local run, and an input is always a string supplied by the person.
func programRunWire(call *DaemonCall, params *DaemonProgramRunParams) error {
	if call == nil || params == nil {
		return ErrProgramInvalid
	}
	if err := programDaemonParams(call, DaemonMethodProgramRun, params); err != nil {
		return err
	}
	if _, err := CanonicalJson(call.Params); err != nil {
		return ErrProgramInvalid
	}
	var fields map[string]any
	if json.Unmarshal(call.Params, &fields) != nil || fields == nil {
		return ErrProgramInvalid
	}
	for key, value := range fields {
		switch key {
		case "program", "network":
			if _, ok := value.(string); !ok {
				return ErrProgramInvalid
			}
		case "inputs":
			entries, ok := value.(map[string]any)
			if !ok {
				return ErrProgramInvalid
			}
			for _, entry := range entries {
				if _, ok := entry.(string); !ok {
					return ErrProgramInvalid
				}
			}
		case "enclave":
			if !ValidProgramEnclaveTarget(params.Enclave) {
				return ErrProgramInvalid
			}
		case "deadline":
			// An ordinary manual deadline is local to its supporting
			// reader. The signed attended-entry command has no such field.
			if params.Enclave != "" {
				return ErrProgramInvalid
			}
		default:
			return ErrProgramInvalid
		}
	}
	return nil
}

// Enrollment may change even while a local control connection is open.
// Resolve the same selected network each time and require the same
// generation, device and authenticated process tree on all hosted networks.
func programDaemonEnclavePermit(daemon *Daemon, call *DaemonCall, network string, source *programDaemonSource, args *ProgramRunArgs) func(context.Context) bool {
	if args == nil || call == nil || call.Hello == nil || !call.Confirmed || call.Hello.Mode != DaemonModeControl ||
		call.Hello.fromContainer || call.Hello.PeerPid <= 0 || call.SessionDone == nil || source == nil || source.underHarness == nil {
		return nil
	}
	peer := call.Hello.PeerPid
	done := call.SessionDone
	current := func(ctx context.Context) bool {
		if ctx.Err() != nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.fromContainer ||
			call.Hello.PeerPid != peer || !call.Confirmed || call.SessionDone != done {
			return false
		}
		select {
		case <-done:
			return false
		default:
			return !source.underHarness(ctx, call)
		}
	}
	if daemon == nil {
		// NewDaemonProgramMethods delegates the authenticated host to
		// its supplied provider. A missing ancestry reader refuses.
		return current
	}
	id, err := daemon.ResolveNetwork(call.Hello, network)
	if err != nil || id == (Id{}) {
		return nil
	}
	core, ok := daemon.SidecarForNetwork(id)
	if !ok || core == nil {
		return nil
	}
	identity := core.currentIdentity()
	if identity == nil || identity.NetworkId != id || identity.SidecarId == (Id{}) || identity.ClientId == (Id{}) || identity.Generation <= 0 {
		return nil
	}
	args.enclaveHost = core
	witness := *call
	witness.Sidecar = core
	witness.NetworkId = id
	control := &harnessDaemonRemote{hosted: daemon.Sidecars, person: func(ctx context.Context, _ *DaemonCall) bool { return current(ctx) }}
	person := control.terminalOwner(&witness)
	return func(ctx context.Context) bool {
		if !person(ctx) {
			return false
		}
		selected, err := daemon.ResolveNetwork(call.Hello, network)
		device, hosted := daemon.SidecarForNetwork(id)
		if err != nil || selected != id || !hosted || device != core {
			return false
		}
		active := core.currentIdentity()
		return active != nil && active.NetworkId == id && active.SidecarId == identity.SidecarId &&
			active.Generation == identity.Generation && active.ClientId == identity.ClientId && ctx.Err() == nil
	}
}
