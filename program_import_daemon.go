//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's import and trust methods (DESIGN-COMPUTE §29.9, §15.3; PROG-M13-10), which ur program import, ur program
// trust and a remote-mode app's Programs() call, registered by ur daemon beside program.* (program_daemon.go) from ur
// program import's own file. Each runs from a local control session alone, so no hook or MCP session reaches a program
// (D-PROG-2), and acts on one network, resolved as program.*'s are:
//
//	program.import.review  {path}: the person's act; reads the .agentx file at path, an absolute path to a regular
//	                       file, through every reader check and answers the sheet with its review id
//	                       (ProgramImportReview); nothing is written
//	program.import         {review, models?}: the person's act; writes that review's program, untrusted, under a new
//	                       id, with the person's model for each agent whose model the sheet marks refused
//	                       (ProgramImportResult)
//	program.trust.review   {program}: the person's act; every agent's instructions with the version they are read
//	                       from (ProgramTrustReview), for ur program trust to print on /dev/tty; nothing is written
//	program.trust          {program, version?}: the person's act; trusts the program, refused where it changed since
//	                       version (ProgramTrustResult)
//	program.instructions   {program, version, agent?, instructions}: the person's act; saves their own text for one
//	                       agent over that version (ProgramInstructionsResult), which voids a schedule's approval
//
// Each is refused to a caller with a harness process among its ancestors unless ur confirmed it on /dev/tty, as program.*
// acts are (ErrProgramPersonAct, §29.6).

package sidecar

import (
	"context"
	"fmt"
)

// The local control methods.
const (
	DaemonMethodProgramImportReview = "program.import.review"
	DaemonMethodProgramImport       = "program.import"
	DaemonMethodProgramTrustReview  = "program.trust.review"
	DaemonMethodProgramTrust        = "program.trust"
	DaemonMethodProgramInstructions = "program.instructions"
)

// program.import.review's params.
type DaemonProgramImportReviewParams struct {
	Network string `json:"network,omitempty"`
	// Absolute, naming a regular file.
	Path string `json:"path"`
}

// program.import's params.
type DaemonProgramImportParams struct {
	Network string `json:"network,omitempty"`
	Review  string `json:"review"`
	// For each agent whose model the sheet marks refused, by its name, one of the sheet's models.
	Models map[string]string `json:"models,omitempty"`
}

// program.trust's params.
type DaemonProgramTrustParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	// The version program.trust.review answered, whose instructions the person read; "" for the newest.
	Version string `json:"version,omitempty"`
}

// program.instructions' params: one agent's new text over the version program.trust.review answered.
type DaemonProgramInstructionsParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	Version string `json:"version"`
	// "" for the entry agent.
	Agent string `json:"agent,omitempty"`
	// Required, "" to leave the agent none.
	Instructions *string `json:"instructions"`
}

// What the import and trust methods are built on outside ur daemon, as an app's tests build them: the import reviews
// and the program list a call's network reaches, and whether its caller runs under a harness process, nil reading as
// under one, the closed reading.
type DaemonProgramImportArgs struct {
	Import          func(ctx context.Context, call *DaemonCall, network string) (*ProgramImport, error)
	List            func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error)
	HarnessAncestor func(ctx context.Context, call *DaemonCall) bool
}

// The import and trust methods ur daemon registers on its hosted networks.
func ProgramImportDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	hosted := func(call *DaemonCall, network string) (*Sidecar, error) {
		networkId, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return sidecar, nil
	}
	return programImportDaemonMethods(&DaemonProgramImportArgs{
		Import: func(ctx context.Context, call *DaemonCall, network string) (*ProgramImport, error) {
			sidecar, err := hosted(call, network)
			if err != nil {
				return nil, err
			}
			return sidecar.ProgramImport()
		},
		List: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) {
			sidecar, err := hosted(call, network)
			if err != nil {
				return nil, err
			}
			return sidecar.ProgramList()
		},
		HarnessAncestor: programDaemonUnderHarness(daemon),
	})
}

// program.import.review, program.import, program.trust.review and program.trust over args, as ur daemon serves them.
// Nil without an Import and a List.
func NewDaemonProgramImportMethods(args *DaemonProgramImportArgs) []*DaemonMethod {
	if args == nil || args.Import == nil || args.List == nil {
		return nil
	}
	copied := *args
	if copied.HarnessAncestor == nil {
		copied.HarnessAncestor = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	return programImportDaemonMethods(&copied)
}

// The methods over args, every source set.
func programImportDaemonMethods(args *DaemonProgramImportArgs) []*DaemonMethod {
	source := &programDaemonSource{underHarness: args.HarnessAncestor}
	return []*DaemonMethod{
		{Name: DaemonMethodProgramImportReview, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramImportReviewParams
			if err := programDaemonParams(call, DaemonMethodProgramImportReview, &params); err != nil {
				return nil, err
			}
			if params.Path == "" {
				return nil, ErrProgramImportSource
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			importer, err := args.Import(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return importer.reviewFile(ctx, params.Path, true, func() bool {
				return source.underHarness == nil || source.underHarness(ctx, call)
			})
		}},
		{Name: DaemonMethodProgramImport, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramImportParams
			if err := programDaemonParams(call, DaemonMethodProgramImport, &params); err != nil {
				return nil, err
			}
			if params.Review == "" {
				return nil, fmt.Errorf("%w: program.import takes a review", ErrProgramInvalid)
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			importer, err := args.Import(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return importer.Import(ctx, params.Review, &ProgramImportChoices{Models: params.Models}, true)
		}},
		{Name: DaemonMethodProgramTrustReview, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramParams
			if err := programDaemonParams(call, DaemonMethodProgramTrustReview, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			// the instructions are the program's writer's text, kept from an agent as the act is
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			list, err := args.List(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.TrustReview(ctx, id)
		}},
		{Name: DaemonMethodProgramTrust, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramTrustParams
			if err := programDaemonParams(call, DaemonMethodProgramTrust, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			var read *Id
			if params.Version != "" {
				version, err := ParseId(params.Version)
				if err != nil || version == (Id{}) {
					return nil, fmt.Errorf("%w: no valid program version", ErrProgramInvalid)
				}
				read = &version
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			list, err := args.List(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.Trust(ctx, id, read, true)
		}},
		{Name: DaemonMethodProgramInstructions, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramInstructionsParams
			if err := programDaemonParams(call, DaemonMethodProgramInstructions, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			version, err := programDaemonId(params.Version)
			if err != nil {
				return nil, err
			}
			if params.Instructions == nil {
				return nil, fmt.Errorf("%w: program.instructions takes a program, its version and instructions", ErrProgramInvalid)
			}
			// what a program tells its agents is the person's to write: an agent never edits one, its own included
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			list, err := args.List(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.SetInstructions(ctx, id, &ProgramInstructionsChange{Version: version, Agent: params.Agent, Instructions: *params.Instructions}, true)
		}},
	}
}
