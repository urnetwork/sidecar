//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's approval settings methods (DESIGN-COMPUTE §27.10; SAFE-M13-10) over the existing network follower and
// EVS component, the member's vault as this daemon reads it (safety_modes.go's hosted scope):
//
//	approvals.settings  the stored switch and approvals:auto's acknowledgment at the current signed version, beside the
//	                    network's say, today's count and the summary line (SafetyApprovalOverview); a plain control
//	                    read, which writes nothing
//	approvals.history   the plain history of automatic decisions in the member's vault (safety_history.go): a control
//	                    read, as `ur approvals --auto` and a remote-mode app's AutoApprovals().History show it
//	approvals.mode      DESIGN §5.8's Confirm method: the person's one switch, auto or ask, written to their vault
//	                    harness config only from control with the ur's confirmation (on /dev/tty, or an app's UI in
//	                    remote mode), and refused to a caller with a harness process among its ancestors, the closed
//	                    reading where the daemon cannot name the caller; never from mcp or hook, a run or a server
//
// Params are read strictly. Safe for concurrent use.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
)

// The control read shared by ur approvals and paired desktop apps, and the person's write.
const (
	DaemonMethodApprovalsSettings = "approvals.settings"
	DaemonMethodApprovalsHistory  = "approvals.history"
	DaemonMethodApprovalsMode     = "approvals.mode"
)

// approvals.mode's refusals, before anything is read.
var (
	errDaemonApprovalsModeUnconfirmed  = errors.New("the approvals mode is set only on the person's confirmed act in a control session")
	errDaemonApprovalsModeUnderHarness = errors.New("the approvals mode is set by a person, never under a harness process (§27.10)")
	errDaemonApprovalsModeParams       = errors.New("approvals.mode takes an optional network string and a mode, auto or ask")
)

// approvals.mode's params: the call's network, empty for .ur's or the only one (§5.8), and the switch.
type DaemonApprovalsModeParams struct {
	Network string `json:"network,omitempty"`
	Mode    string `json:"mode"`
}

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
			settings, err := call.Sidecar.safetyApprovalSettingsFrom(ctx, call.Sidecar.daemonSafetyApprovalScope,
				call.Sidecar.observeDaemonApprovalEvs, call.Sidecar.checkDaemonSafetyApprovalScope)
			if err != nil {
				return nil, err
			}
			return call.Sidecar.safetyApprovalOverview(settings), nil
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

// Sets the selected Sidecar's one approvals switch on the person's confirmed act, and answers the settings as they read
// afterward.
func DaemonSafetyApprovalModeMethod() *DaemonMethod {
	return daemonSafetyApprovalModeMethod(daemonSafetyApprovalUnderHarness)
}

// approvals.mode with underHarness naming whether the caller runs under a harness process; a test's in place of the
// process table's.
func daemonSafetyApprovalModeMethod(underHarness func(ctx context.Context, call *DaemonCall) bool) *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodApprovalsMode,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil || !call.Confirmed {
				return nil, errDaemonApprovalsModeUnconfirmed
			}
			mode, ok := daemonApprovalsModeOf(call.Params)
			if !ok {
				return nil, errDaemonApprovalsModeParams
			}
			if underHarness(ctx, call) {
				return nil, errDaemonApprovalsModeUnderHarness
			}
			settingsJson, err := json.Marshal(&struct {
				Mode string `json:"mode"`
			}{Mode: mode})
			if err != nil {
				return nil, err
			}
			args := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
			if err := call.Sidecar.setSafetyApprovalSettingsFrom(ctx, args, string(settingsJson), call.Sidecar.daemonSafetyApprovalScope,
				call.Sidecar.observeDaemonApprovalEvs, call.Sidecar.checkDaemonSafetyApprovalScope); err != nil {
				return nil, err
			}
			settings, err := call.Sidecar.safetyApprovalSettingsFrom(ctx, call.Sidecar.daemonSafetyApprovalScope,
				call.Sidecar.observeDaemonApprovalEvs, call.Sidecar.checkDaemonSafetyApprovalScope)
			if err != nil {
				return nil, err
			}
			return call.Sidecar.safetyApprovalOverview(settings), nil
		},
	}
}

// The mode params name, strictly: one object holding mode, auto or ask, and at most a network string beside it.
func daemonApprovalsModeOf(params json.RawMessage) (string, bool) {
	if len(params) == 0 {
		return "", false
	}
	object, err := parseHarnessJsonObject(params, 0, len(params))
	if err != nil || len(object.members) == 0 || 2 < len(object.members) {
		return "", false
	}
	mode := ""
	seen := map[string]bool{}
	for _, member := range object.members {
		if seen[member.key] {
			return "", false
		}
		seen[member.key] = true
		value := params[member.valueStart:member.valueEnd]
		switch member.key {
		case "network":
			var network *string
			if json.Unmarshal(value, &network) != nil || network == nil {
				return "", false
			}
		case "mode":
			var named *string
			if json.Unmarshal(value, &named) != nil || named == nil ||
				(*named != safetyApprovalModeAuto && *named != safetyApprovalModeAsk) {
				return "", false
			}
			mode = *named
		default:
			return "", false
		}
	}
	return mode, mode != ""
}

// Whether the call's process has a harness process of its network's runs among its ancestors; true where the daemon
// cannot name the caller, the closed reading.
func daemonSafetyApprovalUnderHarness(ctx context.Context, call *DaemonCall) bool {
	if call.Hello == nil || call.Hello.PeerPid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, int(call.Hello.PeerPid))
}

// approvals.history's params: the call's network, and the oldest decision's time in Unix milliseconds, 0 for all.
type DaemonApprovalsHistoryParams struct {
	Network     string `json:"network,omitempty"`
	SinceMillis int64  `json:"since_ms,omitempty"`
}

// Reads the selected Sidecar's history of automatic decisions, from control alone.
func DaemonSafetyApprovalHistoryMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodApprovalsHistory,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
				return nil, errors.New("the approvals history is read in a control session on a network")
			}
			params := &DaemonApprovalsHistoryParams{}
			if len(call.Params) != 0 {
				if err := decodeDaemonApprovalsParams(call.Params, params); err != nil || params.SinceMillis < 0 {
					return nil, errors.New("the approvals history takes an optional network string and since_ms")
				}
			}
			return call.Sidecar.SafetyAutoHistory(ctx, &SafetyHistoryArgs{SinceMillis: params.SinceMillis})
		},
	}
}

// One JSON object into params, refusing a field it does not know and anything after it.
func decodeDaemonApprovalsParams(data json.RawMessage, params any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(params); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("more than one value")
	}
	return nil
}
