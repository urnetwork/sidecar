//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The network's control socket supplies the verified peer process. A
// caller cannot nominate an unrelated process for taint or private marks.
package sidecar

import (
	"context"
	"encoding/json"
)

// The terminal search method.
const DaemonMethodRg = "files.rg"

// Bind the caller's process ancestry to each protected read.
func DaemonRgMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodRg, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		if call.Sidecar == nil {
			return nil, ErrSidecarSearchUnavailable
		}
		params := struct {
			RgArgs
			// The answer goes to a terminal.
			Near bool `json:"near,omitempty"`
		}{}
		if err := json.Unmarshal(call.Params, &params); err != nil {
			return nil, ErrSearchToolArguments
		}
		args := params.RgArgs
		args.Near = params.Near
		access, err := rgNetworkAccess(ctx, &harnessSidecarNetwork{sidecar: call.Sidecar}, call.Sidecar.clock)
		if err != nil {
			return nil, err
		}
		spool, err := call.Sidecar.Spool()
		if err != nil || spool == nil || spool.Redactor() == nil {
			return nil, ErrRedactionListUnavailable
		}
		access.Redactor = spool.Redactor()
		access.Apart = true
		if call.Hello != nil && call.Hello.PeerPid > 0 {
			pid := int(call.Hello.PeerPid)
			access.Taint = func(ctx context.Context) error { return call.Sidecar.TaintAncestorRuns(ctx, pid) }
			access.Mark = func(ctx context.Context, mark HarnessMark) error {
				if mark == HarnessMarkLimitedUse {
					if err := call.Sidecar.AncestorRunsHeld(ctx, pid); err != nil {
						return err
					}
					return call.Sidecar.MarkAncestorRuns(ctx, pid, RunMarkLimitedUse)
				}
				return call.Sidecar.MarkAncestorRuns(ctx, pid, "private")
			}
		}
		return access.Search(ctx, &args)
	}}
}
