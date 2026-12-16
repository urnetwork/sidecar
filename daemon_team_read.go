//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The native SDK's Team reads use the same verified member scope here as on a local device (AN-12).
// The API sign-in stays in the SDK. The control socket checks only the explicitly selected enrollment,
// never a project default, and answers only its own member's signed role and the signed config pin.
// The SDK checks that pin again after the HTTP read. This method grants no server access.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The same-user control read of the selected enrollment's member scope.
const DaemonMethodTeamReadScope = "team.read.scope"

// Selects an exact hosted identity and its current member. Nothing from the API request travels here.
type daemonTeamReadParams struct {
	Network    string `json:"network"`
	SidecarId  Id     `json:"sidecar_id"`
	Generation int64  `json:"generation"`
	MemberId   Id     `json:"member_id"`
}

// The signed role and chain at the verified head. Neither grants a capability.
type daemonTeamReadReply struct {
	Role  bridge.MemberRole `json:"role"`
	Chain string            `json:"chain"`
}

// Checks the selected network and the committed identity before reporting the member's own signed role.
func DaemonTeamReadScopeMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodTeamReadScope,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Agent != nil ||
				call.Hello.Agent != "" || call.Sidecar == nil || call.NetworkId == (Id{}) {
				return nil, ErrMemberTeamScopeRefused
			}
			var params daemonTeamReadParams
			decoder := json.NewDecoder(bytes.NewReader(call.Params))
			decoder.DisallowUnknownFields()
			if !json.Valid(call.Params) || decoder.Decode(&params) != nil || params.Network != call.NetworkId.String() ||
				params.Network != call.Network || params.SidecarId == (Id{}) || params.Generation <= 0 || params.MemberId == (Id{}) {
				return nil, ErrMemberTeamScopeRefused
			}
			scope, err := call.Sidecar.CaptureMemberTeamScope(ctx, params.MemberId)
			if err != nil || scope.NetworkId() != call.NetworkId || scope.owner.identity.SidecarId != params.SidecarId ||
				scope.owner.identity.Generation != params.Generation {
				return nil, ErrMemberTeamScopeRefused
			}
			role, known := scope.MemberRole(params.MemberId)
			state := call.Sidecar.lifecycleState()
			if !known || role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED ||
				(state != SidecarStateOnline && state != SidecarStateOffline) || !scope.Current() || ctx.Err() != nil {
				return nil, ErrMemberTeamScopeRefused
			}
			return &daemonTeamReadReply{Role: role, Chain: hex.EncodeToString(scope.state.Pin().GetChain())}, nil
		},
	}
}
