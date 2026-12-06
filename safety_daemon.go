//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// The control read shared by ur approvals and paired desktop apps.
const DaemonMethodApprovalsSettings = "approvals.settings"

// The optional network selector for the approval settings read.
type DaemonApprovalsSettingsParams struct {
	Network string `json:"network,omitempty"`
}

// Reads the selected Sidecar's stored preference and current personal acknowledgment.
func DaemonSafetyApprovalSettingsMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodApprovalsSettings,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
				return nil, errors.New("an approval settings read requires a network in a control session")
			}
			if !validDaemonApprovalsSettingsParams(call.Params) {
				return nil, errors.New("approval settings accepts only an optional network string")
			}
			settings, err := call.Sidecar.SafetyApprovalSettings(ctx)
			if err != nil {
				return nil, err
			}
			return settings, nil
		},
	}
}

// The daemon resolves network selection. The read admits one object with at most the network string.
func validDaemonApprovalsSettingsParams(params json.RawMessage) bool {
	if len(params) == 0 {
		return true
	}
	object, err := parseHarnessJsonObject(params, 0, len(params))
	if err != nil {
		return false
	}
	if len(object.members) == 0 {
		return true
	}
	if len(object.members) != 1 || object.members[0].key != "network" {
		return false
	}
	member := object.members[0]
	var network *string
	return json.Unmarshal(params[member.valueStart:member.valueEnd], &network) == nil && network != nil
}
