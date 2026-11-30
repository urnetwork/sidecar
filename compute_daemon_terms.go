//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's compute terms methods (DESIGN-COMPUTE §15.1, §15.3, §21.9; BAL-M13-03): what `ur compute terms` and a
// remote-mode app's Compute().Terms() and AcceptTerms call, on desktop legs only, each on its call's network (§5.8's
// network rule) through its Sidecar's ComputeClient, beside compute_daemon.go's:
//
//	compute.terms          the compute terms' version, the web search clause published now, whole, and every clause
//	                       the network accepted, by whom and when
//	compute.terms.accept   the web search clause at the version shown: a Confirm method (D-CORE-13), the act of an
//	                       Owner or Admin who read the clause on /dev/tty or in an app, never mcp's or hook's
//
// ur daemon registers them (cli/cmd_compute_terms.go), with compute.terms.accept refused to a caller with a harness
// process among its ancestors, as compute.redeem is; ur native-host relays neither. A refusal api answered with a code
// is the reply, {"refusal": {"code", "retry_after_ms"}}, as compute_daemon.go's methods answer one. Safe for concurrent
// use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The methods.
const (
	DaemonMethodComputeTerms       = "compute.terms"
	DaemonMethodComputeTermsAccept = "compute.terms.accept"
)

// compute.terms.accept's params.
type DaemonComputeTermsAcceptParams struct {
	Network string `json:"network,omitempty"`
	// The web search clause's version the person read.
	Version int64 `json:"version"`
}

// The daemon's compute terms methods over backends, as DaemonComputeMethods' are; compute.terms.accept a Confirm
// method (the file header). The daemon's composition registers them with RegisterMethod.
func DaemonComputeTermsMethods(backends *DaemonComputeBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonComputeBackends{}
	}
	clientOf := backends.Client
	if clientOf == nil {
		clientOf = func(sidecar *Sidecar) (*ComputeClient, error) {
			return sidecar.ComputeClient()
		}
	}
	open := func(call *DaemonCall, params any) (*ComputeClient, error) {
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return nil, fmt.Errorf("%w: %w", errDaemonComputeParams, err)
		}
		if call.Sidecar == nil {
			return nil, fmt.Errorf("%w: no network's sidecar", errDaemonComputeParams)
		}
		return clientOf(call.Sidecar)
	}
	answer := func(result any, err error) (any, error) {
		var apiErr *SidecarApiError
		if errors.As(err, &apiErr) && apiErr.Code != "" {
			return &DaemonComputeRefusalReply{Refusal: &DaemonComputeRefusal{Code: apiErr.Code, RetryAfterMs: apiErr.RetryAfterMs}}, nil
		}
		if err != nil {
			return nil, err
		}
		return result, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodComputeTerms,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				client, err := open(call, &DaemonComputeParams{})
				if err != nil {
					return nil, err
				}
				return answer(client.Terms(ctx))
			},
		},
		{
			Name:    DaemonMethodComputeTermsAccept,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed {
					return nil, errDaemonComputeUnconfirmed
				}
				params := &DaemonComputeTermsAcceptParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if params.Version <= 0 {
					return nil, fmt.Errorf("%w: an acceptance names the clause's version", errDaemonComputeParams)
				}
				return answer(client.AcceptTerms(ctx, params.Version))
			},
		},
	}
}
