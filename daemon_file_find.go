//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The terminal and paired clients ask their network's daemon to resolve and
// rank readable files. Only the verified peer process can authorize inclusion.
package sidecar

import (
	"context"
	"encoding/json"
)

// The network-scoped files lookup method.
const DaemonMethodFind = "files.find"

// Bind a caller's ancestor taint to the control socket before returning data.
func DaemonFileFindMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodFind, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		if call.Sidecar == nil {
			return nil, ErrSidecarSearchUnavailable
		}
		var params struct {
			FileFindArgs
			Network string `json:"network,omitempty"`
			From    string `json:"from,omitempty"`
			Places  bool   `json:"places,omitempty"`
			// The answer goes to a terminal.
			Near bool `json:"near,omitempty"`
		}
		if err := json.Unmarshal(call.Params, &params); err != nil {
			return nil, ErrSearchToolArguments
		}
		params.FileFindArgs.from, params.FileFindArgs.places, params.FileFindArgs.Near = params.From, params.Places, params.Near
		guard := daemonCallGuard(daemonNoGuard{})
		if call.daemon != nil {
			guard = daemonCallGuardOf(call.daemon, call.Hello)
		}
		return daemonFindFiles(ctx, guard, params.FileFindArgs, call.Sidecar.callerFindMail, call.Sidecar.FindFiles)
	}}
}

// The caller's search with find. guard judges the caller by the runs of every hosted network, whichever was asked: an
// agent of another network's run is none the less one, and what it reads here taints and marks that run. mail says what
// of the asked network's mail the caller may use.
func daemonFindFiles(ctx context.Context, guard daemonCallGuard, args FileFindArgs, mail func(ctx context.Context, underHarness bool) FileFindMail,
	find func(ctx context.Context, args FileFindArgs, taint func(ctx context.Context) error) (*FileFindResult, error)) (*FileFindResult, error) {
	underHarness := guard.harness(ctx)
	args.Mail = mail(ctx, underHarness)
	out, err := find(ctx, args, guard.taintContent)
	if err != nil {
		return nil, err
	}
	if out.Private && underHarness {
		// sessions make an answer private as mail does
		if err := guard.markPrivate(ctx); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// What a file search of a caller may use of the mail. The person's own command uses all of it. One that a harness runs,
// or that nobody can tell, uses it as an MCP session does: only while the person's mcp_mail switch is on.
func (self *Sidecar) callerFindMail(ctx context.Context, underHarness bool) FileFindMail {
	if !underHarness {
		return FileFindMailPerson
	}
	read, err := self.ModelsKey(ctx)
	if err != nil || read == nil || read.Key == nil || read.Unreadable || !read.Key.McpMailOn() || self.mailCalendarLocalCheck() != nil {
		return FileFindMailNone
	}
	return FileFindMailRun
}
