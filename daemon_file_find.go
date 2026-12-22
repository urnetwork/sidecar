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
		}
		if err := json.Unmarshal(call.Params, &params); err != nil {
			return nil, ErrSearchToolArguments
		}
		params.FileFindArgs.from = params.From
		return call.Sidecar.FindFiles(ctx, params.FileFindArgs, func(ctx context.Context) error {
			if call.Hello == nil || call.Hello.PeerPid <= 0 {
				return errHarnessDesignNotAllowed
			}
			return call.Sidecar.TaintAncestorRuns(ctx, int(call.Hello.PeerPid))
		})
	}}
}
