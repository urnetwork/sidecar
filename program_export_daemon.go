//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's export methods (DESIGN-COMPUTE §29.7, §15.3; PROG-M13-08), which ur program export and a remote-mode
// app's Programs() call, registered by ur daemon beside program.* (program_daemon.go) from ur program export's own
// file. Each runs from a local control session alone, so no hook or MCP session reaches a program (D-PROG-2), and acts
// on one network, resolved as program.*'s are:
//
//	program.export.review  {program, history?}: the person's act; reviews the program's export and answers the sheet
//	                       with its review id (ProgramExportReview); history is refused as not built
//	program.export         {review, path}: the person's act; writes exactly what that review showed to path, an absolute
//	                       path where no file stands, through a private temporary file beside it (ProgramExportResult);
//	                       the review is spent, whatever the outcome
//
// Both are refused to a caller with a harness process among its ancestors unless ur confirmed them on /dev/tty, as
// program.* acts are (ErrProgramPersonAct, §29.6).

package sidecar

import (
	"context"
	"fmt"
)

// The local control methods.
const (
	DaemonMethodProgramExportReview = "program.export.review"
	DaemonMethodProgramExport       = "program.export"
)

// program.export.review's params.
type DaemonProgramExportReviewParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	// The history with the manifest: refused until history export is built.
	History bool `json:"history,omitempty"`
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
	return []*DaemonMethod{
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
			exporter, err := export(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return exporter.Review(ctx, &ProgramExportArgs{ProgramId: id, History: params.History}, true)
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
			exporter, err := export(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return exporter.ExportFile(ctx, params.Review, params.Path, true)
		}},
	}
}
