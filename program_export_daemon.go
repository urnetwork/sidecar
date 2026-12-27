//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's export methods (DESIGN-COMPUTE §29.7, §15.3; PROG-M13-08), which ur program export and a remote-mode
// app's Programs() call, registered by ur daemon beside program.* (program_daemon.go) from ur program export's own
// file. Each runs from a local control session alone, so no hook or MCP session reaches a program (D-PROG-2), and acts
// on one network, resolved as program.*'s are:
//
//	program.export.review  {program, history?}: the person's act; reviews the program's export and answers the sheet
//	                       with its review id (ProgramExportReview)
//  program.export.editor  Review the model and disclosure before a person requests a proposal.
//  program.export.propose Invoke the editor for the same reviewed goal and history permission.
//  program.export.decide  Edit, accept or discard one exact version of the preview.
//	program.export         {review, path}: the person's act; writes exactly what that review showed to path, an absolute
//	                       path where no file stands, through a private temporary file beside it (ProgramExportResult);
//	                       the review is spent, whatever the outcome
//
// Both are refused to a caller with a harness process among its ancestors, as program.* acts are (program_daemon.go;
// ErrProgramPersonAct, §29.6).

package sidecar

import (
	"context"
	"fmt"
)

// The local control methods.
const (
	DaemonMethodProgramEditor       = "program.export.editor"
	DaemonMethodProgramPropose      = "program.export.propose"
	DaemonMethodProgramDecide       = "program.export.decide"
	DaemonMethodProgramExportReview = "program.export.review"
	DaemonMethodProgramExport       = "program.export"
)

// program.export.review's params.
type DaemonProgramExportReviewParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	// The separately selected history, citations and files of this review.
	History   bool     `json:"history,omitempty"`
	Proposal  string   `json:"proposal,omitempty"`
	Citations []string `json:"citations,omitempty"`
	Binary    []string `json:"binary,omitempty"`
}

// One person-only editor request. Only the second step carries the exact review token.
type DaemonProgramEditorParams struct {
	Network      string `json:"network,omitempty"`
	Program      string `json:"program"`
	Goal         string `json:"goal"`
	AllowHistory bool   `json:"allow_history"`
	EditorReview string `json:"editor_review,omitempty"`
}

// The decision on a displayed proposal. An edit returns a fresh token to the caller.
type DaemonProgramDecisionParams struct {
	Network      string            `json:"network,omitempty"`
	Proposal     string            `json:"proposal"`
	Decision     string            `json:"decision"`
	Instructions map[string]string `json:"instructions,omitempty"`
	PlanModels   map[string]string `json:"plan_models,omitempty"`
}

// program.export's params.
type DaemonProgramExportParams struct {
	Network string `json:"network,omitempty"`
	Review  string `json:"review"`
	// Absolute, where no file stands.
	Path string `json:"path"`
}

// What the export methods are built on outside ur daemon, as an app's tests build them: the export reviews a call's
// network reaches, and whether its caller runs under a harness process, nil reading as under one, the closed reading.
type DaemonProgramExportArgs struct {
	Export          func(ctx context.Context, call *DaemonCall, network string) (*ProgramExport, error)
	HarnessAncestor func(ctx context.Context, call *DaemonCall) bool
}

// The export methods ur daemon registers on its hosted networks.
func ProgramExportDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	return programExportDaemonMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramExport, error) {
		networkId, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return sidecar.ProgramExport()
	}, programDaemonUnderHarness(daemon))
}

// program.export.review and program.export over args, as ur daemon serves them. Nil without an Export.
func NewDaemonProgramExportMethods(args *DaemonProgramExportArgs) []*DaemonMethod {
	if args == nil || args.Export == nil {
		return nil
	}
	underHarness := args.HarnessAncestor
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	return programExportDaemonMethods(args.Export, underHarness)
}

// The methods over export.
func programExportDaemonMethods(export func(ctx context.Context, call *DaemonCall, network string) (*ProgramExport, error),
	underHarness func(ctx context.Context, call *DaemonCall) bool) []*DaemonMethod {
	source := &programDaemonSource{underHarness: underHarness}
	editor := func(method string) *DaemonMethod {
		// a proposal is as long as its model's work, which nothing keeps for a second try: it ends with the review's life or
		// with the caller who asked for it
		return &DaemonMethod{Name: method, Long: method == DaemonMethodProgramPropose, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramEditorParams
			if err := programDaemonParams(call, method, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			ctx = withDaemonMemberTeamScope(ctx)
			exporter, err := export(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			args := &ProgramEditorArgs{ProgramId: id, Goal: params.Goal, AllowHistory: params.AllowHistory, EditorReview: params.EditorReview}
			if method == DaemonMethodProgramEditor {
				return exporter.ReviewEditor(ctx, args, true)
			}
			return exporter.Propose(ctx, args, true)
		}}
	}
	return []*DaemonMethod{
		editor(DaemonMethodProgramEditor),
		editor(DaemonMethodProgramPropose),
		{Name: DaemonMethodProgramDecide, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramDecisionParams
			if err := programDaemonParams(call, DaemonMethodProgramDecide, &params); err != nil {
				return nil, err
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			ctx = withDaemonMemberTeamScope(ctx)
			exporter, err := export(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return exporter.Decide(ctx, &ProgramEditorDecision{Proposal: params.Proposal, Decision: params.Decision, Instructions: params.Instructions, PlanModels: params.PlanModels}, true)
		}},
		{Name: DaemonMethodProgramExportReview, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramExportReviewParams
			if err := programDaemonParams(call, DaemonMethodProgramExportReview, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			ctx = withDaemonMemberTeamScope(ctx)
			exporter, err := export(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return exporter.Review(ctx, &ProgramExportArgs{ProgramId: id, History: params.History, Proposal: params.Proposal, Citations: params.Citations, Binary: params.Binary}, true)
		}},
		{Name: DaemonMethodProgramExport, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramExportParams
			if err := programDaemonParams(call, DaemonMethodProgramExport, &params); err != nil {
				return nil, err
			}
			if params.Review == "" {
				return nil, fmt.Errorf("%w: program.export takes a review and a path", ErrProgramInvalid)
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			ctx = withDaemonMemberTeamScope(ctx)
			exporter, err := export(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return exporter.ExportFile(ctx, params.Review, params.Path, true)
		}},
	}
}
