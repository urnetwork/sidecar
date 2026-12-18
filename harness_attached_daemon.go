//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The control session's attached task calls (§15.1, §15.3). A confirmed
// request is the person's only on a process lineage the daemon can verify.

package sidecar

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

// A network-scoped action. No caller identity, session credentials, claimed
// approval, or harness provenance are passed along with its actual inputs.
type DaemonRunsParams struct {
	Network string          `json:"network,omitempty"`
	Request json.RawMessage `json:"request,omitempty"`
}

// Control calls only. MCP and hook traffic is served by the specific adapters,
// never by this app's personal endpoint.
func DaemonRunsMethods(backends *DaemonAgentsBackends) []*DaemonMethod {
	methods := []*DaemonMethod{}
	for _, name := range []string{"runs.offers", "runs.list", "runs.start", "runs.steer", "runs.stop", "runs.answer"} {
		methods = append(methods, &DaemonMethod{
			Name: name, Network: true, Confirm: name == "runs.answer",
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrDaemonAgentsUnconfirmed
				}
				params := &DaemonRunsParams{}
				if len(call.Params) > 0 && (jsontext.Value(call.Params).Kind() != '{' || jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)) != nil) {
					return nil, errAttachedInput
				}
				writing := name != "runs.offers" && name != "runs.list"
				under := backends == nil || backends.UnderHarness == nil || backends.UnderHarness(ctx, call)
				if under && writing || !call.Confirmed && writing {
					return nil, ErrDaemonAgentsUnconfirmed
				}
				if under && (backends == nil || backends.TaintAncestors == nil || backends.TaintAncestors(ctx, call) != nil) {
					return nil, ErrAgentsTaintFirst
				}
				if call.Sidecar == nil {
					return nil, ErrAgentsUnavailable
				}
				if call.SessionDone != nil {
					select {
					case <-call.SessionDone:
						return nil, context.Canceled
					default:
					}
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					defer cancel()
					go func() {
						select {
						case <-call.SessionDone:
							cancel()
						case <-ctx.Done():
						}
					}()
				}
				return call.Sidecar.AttachedRunAsPerson(ctx, name, params.Request)
			},
		})
	}
	return methods
}
