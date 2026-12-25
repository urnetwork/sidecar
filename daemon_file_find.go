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
		}
		if err := json.Unmarshal(call.Params, &params); err != nil {
			return nil, ErrSearchToolArguments
		}
		pid := 0
		if call.Hello != nil {
			pid = int(call.Hello.PeerPid)
		}
		params.Mail = call.Sidecar.callerFindMail(ctx, pid)
		out, err := call.Sidecar.FindFiles(ctx, params.FileFindArgs, func(ctx context.Context) error {
			if pid <= 0 {
				return errHarnessDesignNotAllowed
			}
			return call.Sidecar.TaintAncestorRuns(ctx, pid)
		})
		if err != nil {
			return nil, err
		}
		if params.Mail == FileFindMailRun && out.Private {
			if err := call.Sidecar.MarkAncestorRuns(ctx, pid, daemonContentPrivateMark); err != nil {
				return nil, err
			}
		}
		return out, nil
	}}
}

// What a file search of the program pid may use of the mail. The person's own command uses all of it. One that a
// harness runs, or that nobody can tell, uses it as an MCP session does: only while the person's mcp_mail switch is on.
func (self *Sidecar) callerFindMail(ctx context.Context, pid int) FileFindMail {
	if pid <= 0 {
		return FileFindMailNone
	}
	if !self.HarnessAncestor(ctx, pid) {
		return FileFindMailPerson
	}
	read, err := self.ModelsKey(ctx)
	if err != nil || read == nil || read.Key == nil || read.Unreadable || !read.Key.McpMailOn() || self.mailCalendarLocalCheck() != nil {
		return FileFindMailNone
	}
	return FileFindMailRun
}
