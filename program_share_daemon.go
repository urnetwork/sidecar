//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's share methods (DESIGN-COMPUTE §29.11, §15.3; PROG-M13-15), which ur program share and unshare and a
// remote-mode app's Programs() call, registered by ur daemon beside program.* (program_daemon.go) from ur program
// share's own file. Each runs from a local control session alone, so no hook or MCP session reaches a program
// (D-PROG-2), and acts on one network, resolved as program.*'s are:
//
//	program.share.review  {program, proposal?, history?, citations?, binary?, audience?, description?}: the person's act;
//	                      reviews the program's share, or the piece of it that an accepted proposal is, and answers
//	                      the sheet with its review id (ProgramShareReview). A description is an import's alone
//	program.share         {review}: the person's act; files kind 28, answering pending with the approval's id until a
//	                      person approves it on an approval-capable device, then shared with the link
//	                      (ProgramShareResult); call it again with the same review while pending
//	program.unshare       {share} or {program, all}: the person's act; revokes one share, or every share of the program
//	                      (ProgramUnshareResult)
//
// Each is refused to a caller with a harness process among its ancestors, as program.* acts are (program_daemon.go;
// ErrProgramPersonAct, §29.6). The device answering is one that runs ur daemon, so the sheet names it
// among the devices that will serve the share.

package sidecar

import (
	"context"
	"fmt"
)

// The local control methods.
const (
	DaemonMethodProgramShareReview = "program.share.review"
	DaemonMethodProgramShare       = "program.share"
	DaemonMethodProgramUnshare     = "program.unshare"
	DaemonMethodProgramShareNarrow = "program.share.narrow"
)

// program.share.review's params.
type DaemonProgramShareReviewParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	// The separately selected history, citations and files of this review.
	History   bool     `json:"history,omitempty"`
	Proposal  string   `json:"proposal,omitempty"`
	Citations []string `json:"citations,omitempty"`
	Binary    []string `json:"binary,omitempty"`
	// Who may sign in to the graph and the file: team, the network's members, which none reads as, or anyone.
	Audience string `json:"audience,omitempty"`
	// What the sharer says of an import (§43.5).
	Description string `json:"description,omitempty"`
}

// program.share's params.
type DaemonProgramShareParams struct {
	Network string `json:"network,omitempty"`
	Review  string `json:"review"`
}

// program.unshare's params: a share, or a program with all.
type DaemonProgramUnshareParams struct {
	Network string `json:"network,omitempty"`
	Share   string `json:"share,omitempty"`
	Program string `json:"program,omitempty"`
	All     bool   `json:"all,omitempty"`
}

// program.share.narrow's params: the share, which the network's members alone sign in to from then on.
type DaemonProgramShareNarrowParams struct {
	Network string `json:"network,omitempty"`
	Share   string `json:"share"`
}

// What the share methods are built on outside ur daemon, as an app's tests build them: the shares a call's network
// reaches, and whether its caller runs under a harness process, nil reading as under one, the closed reading.
type DaemonProgramShareArgs struct {
	Shares          func(ctx context.Context, call *DaemonCall, network string) (*ProgramShares, error)
	HarnessAncestor func(ctx context.Context, call *DaemonCall) bool
}

// The share methods ur daemon registers on its hosted networks.
func ProgramShareDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	return programShareDaemonMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramShares, error) {
		networkId, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return sidecar.ProgramShares()
	}, programDaemonUnderHarness(daemon))
}

// program.share.review, program.share, program.unshare and program.share.narrow over args, as ur daemon serves them. Nil without Shares.
func NewDaemonProgramShareMethods(args *DaemonProgramShareArgs) []*DaemonMethod {
	if args == nil || args.Shares == nil {
		return nil
	}
	underHarness := args.HarnessAncestor
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	return programShareDaemonMethods(args.Shares, underHarness)
}

// The methods over shares.
func programShareDaemonMethods(shares func(ctx context.Context, call *DaemonCall, network string) (*ProgramShares, error),
	underHarness func(ctx context.Context, call *DaemonCall) bool) []*DaemonMethod {
	source := &programDaemonSource{underHarness: underHarness}
	return []*DaemonMethod{
		{Name: DaemonMethodProgramShareReview, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramShareReviewParams
			if err := programDaemonParams(call, DaemonMethodProgramShareReview, &params); err != nil {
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
			component, err := shares(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return component.Review(ctx, &ProgramShareArgs{ProgramId: id, History: params.History, Proposal: params.Proposal, Citations: params.Citations, Binary: params.Binary,
				Audience: params.Audience, Description: params.Description, daemon: true}, true)
		}},
		{Name: DaemonMethodProgramShare, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramShareParams
			if err := programDaemonParams(call, DaemonMethodProgramShare, &params); err != nil {
				return nil, err
			}
			if params.Review == "" {
				return nil, fmt.Errorf("%w: program.share takes a review", ErrProgramInvalid)
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			// a share with its history reads that history anew as it is written, under the scope its review was read under
			ctx = withDaemonMemberTeamScope(ctx)
			component, err := shares(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return component.Share(ctx, params.Review, true)
		}},
		{Name: DaemonMethodProgramUnshare, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramUnshareParams
			if err := programDaemonParams(call, DaemonMethodProgramUnshare, &params); err != nil {
				return nil, err
			}
			if (params.Share == "") == (params.Program == "") || params.All != (params.Program != "") {
				return nil, fmt.Errorf("%w: program.unshare takes a share, or a program with all", ErrProgramInvalid)
			}
			programId := Id{}
			if params.Program != "" {
				id, err := programDaemonId(params.Program)
				if err != nil {
					return nil, err
				}
				programId = id
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			component, err := shares(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			if params.Share != "" {
				return component.Unshare(ctx, params.Share, true)
			}
			return component.UnshareAll(ctx, programId, true)
		}},
		{Name: DaemonMethodProgramShareNarrow, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramShareNarrowParams
			if err := programDaemonParams(call, DaemonMethodProgramShareNarrow, &params); err != nil {
				return nil, err
			}
			if params.Share == "" {
				return nil, fmt.Errorf("%w: program.share.narrow takes a share", ErrProgramInvalid)
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			component, err := shares(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return component.Narrow(ctx, params.Share, true)
		}},
	}
}
