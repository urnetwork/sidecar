//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// The daemon's methods for the report of missing commands (missing_commands.go).
const (
	DaemonMethodBashMissingNote = "bash.missing.note"
	DaemonMethodBashMissingShow = "bash.missing.show"
	DaemonMethodBashMissingSet  = "bash.missing.set"
)

// An agent asked for the person's setting.
var ErrMissingCommandsPersonOnly = errors.New("only you can have missing commands reported: use a terminal of your own, or the app")

// The commands a script didn't find, to be counted or not.
type DaemonBashMissingNoteParams struct {
	Network string `json:"network,omitempty"`
	// One for each time a command was missing.
	Names []string `json:"names"`
}

// What noting them asks of the caller.
type DaemonBashMissingNoteReply struct {
	// The person may be asked now, once, whether to report them.
	Offer bool `json:"offer,omitempty"`
}

// bash.missing.show's and bash.missing.set's params.
type DaemonBashMissingParams struct {
	Network string `json:"network,omitempty"`
	// The session by its run's id, "" for the caller's own. A caller in none means new sessions.
	Run string `json:"run,omitempty"`
	On  bool   `json:"on,omitempty"`
}

// What the daemon's missing-command methods need of their host.
type DaemonBashMissingBackends struct {
	// The run of the harness that the caller is in, nil for a person's own terminal.
	AncestorRun func(ctx context.Context, call *DaemonCall) (*Id, error)
	// Whether a name is public already.
	IsKnown func(name string) bool
}

// The daemon's methods that note missing commands and show and set their report. Only a caller outside the harness may
// set it.
func DaemonBashMissingMethods(backends *DaemonBashMissingBackends) []*DaemonMethod {
	serve := func(name string, serve func(ctx context.Context, call *DaemonCall, missing *MissingCommands) (any, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Sidecar == nil {
				return nil, ErrComputeComponentUnavailable
			}
			missing, err := call.Sidecar.MissingCommands()
			if err != nil {
				return nil, err
			}
			return serve(ctx, call, missing)
		}}
	}
	runOf := func(ctx context.Context, call *DaemonCall, named string) (Id, error) {
		if named != "" {
			return ParseId(named)
		}
		runId, err := backends.AncestorRun(ctx, call)
		if runId == nil || err != nil {
			return Id{}, err
		}
		return *runId, nil
	}
	return []*DaemonMethod{
		serve(DaemonMethodBashMissingNote, func(ctx context.Context, call *DaemonCall, missing *MissingCommands) (any, error) {
			params := &DaemonBashMissingNoteParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			runId, err := runOf(ctx, call, "")
			if err != nil {
				return nil, err
			}
			offer, err := missing.Note(ctx, runId, params.Names, !call.UnderHarness(ctx), backends.IsKnown)
			if err != nil {
				return nil, err
			}
			return &DaemonBashMissingNoteReply{Offer: offer}, nil
		}),
		serve(DaemonMethodBashMissingShow, func(ctx context.Context, call *DaemonCall, missing *MissingCommands) (any, error) {
			params := &DaemonBashMissingParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			runId, err := runOf(ctx, call, params.Run)
			if err != nil {
				return nil, err
			}
			return missing.View(runId)
		}),
		serve(DaemonMethodBashMissingSet, func(ctx context.Context, call *DaemonCall, missing *MissingCommands) (any, error) {
			params := &DaemonBashMissingParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			if call.UnderHarness(ctx) {
				return nil, ErrMissingCommandsPersonOnly
			}
			runId, err := runOf(ctx, call, params.Run)
			if err != nil {
				return nil, err
			}
			if err := missing.Set(ctx, runId, params.On); err != nil {
				return nil, err
			}
			return missing.View(runId)
		}),
	}
}
