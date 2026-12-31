//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The native SDK's Team reads use the same verified member scope here as on a local device (AN-12, AN-86).
// The API sign-in stays in the SDK. The control socket checks only the explicitly selected enrollment,
// never a project default, and answers only what the signed config says at one head:
//
//	team.read.scope   the enrolled member's own signed role and the config pin
//	team.read.roles   the signed roles of the members a page names, at the pin the caller already holds
//	team.read.wait    the same answer as team.read.scope, once the head moved past the caller's pin or the wait is over
//
// The SDK checks that pin again after the HTTP read. No method here grants server access.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The same-user control read of the selected enrollment's member scope.
	DaemonMethodTeamReadScope = "team.read.scope"
	// The signed roles a page of people shows.
	DaemonMethodTeamReadRoles = "team.read.roles"
	// Waits for the head a settings view was read at to move.
	DaemonMethodTeamReadWait = "team.read.wait"
)

// The most members one team.read.roles call names. The SDK splits a longer page.
const DaemonTeamReadRoleCount = 1000

// Selects an exact hosted identity and its current member. Nothing from the API request travels here.
type daemonTeamReadParams struct {
	Network    string `json:"network"`
	SidecarId  Id     `json:"sidecar_id"`
	Generation int64  `json:"generation"`
	MemberId   Id     `json:"member_id"`
}

// The members whose roles are asked for, at the head the caller read the scope at.
type daemonTeamReadRolesParams struct {
	daemonTeamReadParams
	Chain     string `json:"chain"`
	MemberIds []Id   `json:"member_ids"`
}

// The head the caller read its settings at, and how long the call may wait for the next one.
type daemonTeamReadWaitParams struct {
	daemonTeamReadParams
	Chain string `json:"chain"`
	// at most SidecarLocalSettings.EventWaitTimeout. Zero or less answers at once
	WaitMs int64 `json:"wait_ms"`
}

// The signed role and chain at the verified head. Neither grants a capability.
type daemonTeamReadReply struct {
	Role  bridge.MemberRole `json:"role"`
	Chain string            `json:"chain"`
}

// A member the signed config does not name is left out.
type daemonTeamReadRolesReply struct {
	Chain string                `json:"chain"`
	Roles []*daemonTeamReadRole `json:"roles"`
}

// One member's signed role.
type daemonTeamReadRole struct {
	MemberId Id                `json:"member_id"`
	Role     bridge.MemberRole `json:"role"`
}

// Checks the selected network and the committed identity before reporting the member's own signed role.
func DaemonTeamReadScopeMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodTeamReadScope,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &daemonTeamReadParams{}
			if !decodeDaemonTeamRead(call, params) {
				return nil, ErrMemberTeamScopeRefused
			}
			_, reply, err := params.capture(ctx, call)
			if err != nil {
				return nil, err
			}
			return reply, nil
		},
	}
}

// The signed roles of the named members, for a caller that still holds the current pin.
func DaemonTeamReadRolesMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodTeamReadRoles,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &daemonTeamReadRolesParams{}
			if !decodeDaemonTeamRead(call, params) || DaemonTeamReadRoleCount < len(params.MemberIds) {
				return nil, ErrMemberTeamScopeRefused
			}
			scope, own, err := params.capture(ctx, call)
			if err != nil {
				return nil, err
			}
			if own.Chain != params.Chain {
				return nil, ErrMemberTeamScopeRefused
			}
			reply := &daemonTeamReadRolesReply{Chain: own.Chain, Roles: []*daemonTeamReadRole{}}
			for _, memberId := range params.MemberIds {
				if role, known := scope.MemberRole(memberId); known && role != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
					reply.Roles = append(reply.Roles, &daemonTeamReadRole{MemberId: memberId, Role: role})
				}
			}
			if !scope.Current() {
				return nil, ErrMemberTeamScopeRefused
			}
			return reply, nil
		},
	}
}

// Answers when the head is no longer the caller's, or the wait is over. A scope that ends while it waits refuses.
func DaemonTeamReadWaitMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodTeamReadWait,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &daemonTeamReadWaitParams{}
			if !decodeDaemonTeamRead(call, params) {
				return nil, ErrMemberTeamScopeRefused
			}
			reply, err := params.wait(ctx, call)
			if err != nil {
				return nil, err
			}
			return reply, nil
		},
	}
}

// Decodes the params of a person's control call. An agent's, a hook's or one on no named network has none.
func decodeDaemonTeamRead(call *DaemonCall, params any) bool {
	if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Agent != nil ||
		call.Hello.Agent != "" || call.Sidecar == nil || call.NetworkId == (Id{}) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	return json.Valid(call.Params) && decoder.Decode(params) == nil
}

// The verified scope of exactly this enrollment and member, with the member's own role and the pin. A lock held or a head
// that moved while it was read says ErrMemberTeamScopeBusy, which is no answer about the member.
func (self *daemonTeamReadParams) capture(ctx context.Context, call *DaemonCall) (*MemberTeamScope, *daemonTeamReadReply, error) {
	if !ToolIdNames(self.Network, call.NetworkId) || self.Network != call.Network || self.SidecarId == (Id{}) ||
		self.Generation <= 0 || self.MemberId == (Id{}) {
		return nil, nil, ErrMemberTeamScopeRefused
	}
	scope, err := call.Sidecar.captureDaemonMemberTeamScope(ctx, self.MemberId)
	if errors.Is(err, ErrMemberTeamScopeBusy) {
		// no answer about the member: the app asks again
		return nil, nil, ErrMemberTeamScopeBusy
	}
	if err != nil || scope.NetworkId() != call.NetworkId || scope.owner.identity.SidecarId != self.SidecarId ||
		scope.owner.identity.Generation != self.Generation {
		return nil, nil, ErrMemberTeamScopeRefused
	}
	role, known := scope.MemberRole(self.MemberId)
	state := call.Sidecar.lifecycleState()
	if !known || role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED ||
		(state != SidecarStateOnline && state != SidecarStateOffline) || ctx.Err() != nil {
		return nil, nil, ErrMemberTeamScopeRefused
	}
	if !scope.Current() {
		return nil, nil, ErrMemberTeamScopeBusy
	}
	return scope, &daemonTeamReadReply{Role: role, Chain: hex.EncodeToString(scope.state.Pin().GetChain())}, nil
}

// Reads the scope at each move of its config, until the pin is another one.
func (self *daemonTeamReadWaitParams) wait(ctx context.Context, call *DaemonCall) (*daemonTeamReadReply, error) {
	settings := call.Sidecar.settings
	var timeout <-chan time.Time
	if limit := settings.LocalSettings.EventWaitTimeout; 0 < self.WaitMs {
		// compared in milliseconds first, so a huge wait_ms cannot overflow
		if self.WaitMs < limit.Milliseconds() {
			limit = time.Duration(self.WaitMs) * time.Millisecond
		}
		timeout = clockOrReal(settings.Clock).After(limit)
	}
	for {
		scope, reply, err := self.capture(ctx, call)
		if err != nil {
			return nil, err
		}
		if reply.Chain != self.Chain || timeout == nil {
			return reply, nil
		}
		_, moved := scope.client.position.Get()
		if !scope.Current() {
			// the head moved between the capture and the subscription
			continue
		}
		testHookBarrier("daemon.team.read.wait", "")
		select {
		case <-moved:
		case <-scope.instanceChanged:
		case <-scope.followerChanged:
		case <-scope.client.ctx.Done():
		case <-timeout:
			timeout = nil
		case <-call.SessionDone:
			return nil, ErrMemberTeamScopeRefused
		case <-ctx.Done():
			return nil, ErrMemberTeamScopeRefused
		}
	}
}
