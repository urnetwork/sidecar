//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// What the network's own roles let their people manage, for a remote-mode app and ur (identity_role_rights.go; DESIGN-UI
// TM6), each the core's own, as daemon_team_roles.go's for a person's built-in role:
//
//	team.rights.plan                         what giving a role these rights and holders would do. Signs nothing
//	team.rights.change                       signs that plan, by its digest, under the daemon's own presence prompt: ur's
//	team.rights.change.begin, .finish        the same by §5.8's two calls, the app's presence key signing between them
//
// A change that waits is signed by team.changes.sign.

package sidecar

import (
	"context"
)

const (
	DaemonMethodTeamRightsPlan         = "team.rights.plan"
	DaemonMethodTeamRightsChange       = "team.rights.change"
	DaemonMethodTeamRightsChangeBegin  = "team.rights.change.begin"
	DaemonMethodTeamRightsChangeFinish = "team.rights.change.finish"
)

const daemonPresenceKindTeamRights = "team.rights.change"

// team.rights.plan's params, and the first call's of a change.
type DaemonTeamRightsParams struct {
	Network string `json:"network,omitempty"`
	RoleId  Id     `json:"role_id"`
	// Every right the role has from then on, by name, and everybody who holds it.
	Rights    []string `json:"rights"`
	MemberIds []Id     `json:"member_ids"`
	// By member id, the address that was shown for each person who gains something, empty for one the server's member list
	// gives none.
	Addresses DaemonTeamAddresses `json:"addresses,omitempty"`
	// The change's alone: the plan the person confirmed.
	Digest string `json:"digest,omitempty"`
}

// The rights that the call names, or an error for a name that isn't one.
func (self *DaemonTeamRightsParams) rights() (MemberRights, error) {
	rights := MemberRights(0)
	for _, name := range self.Rights {
		right, err := ParseMemberRight(name)
		if err != nil {
			return 0, err
		}
		rights |= right
	}
	return rights, nil
}

// The methods, each on its call's network's Sidecar.
func DaemonTeamRightsMethods(daemon *Daemon) []*DaemonMethod {
	changeOf := func(call *DaemonCall) (*DaemonTeamRightsParams, MemberRights, error) {
		params := &DaemonTeamRightsParams{}
		if err := decodeDaemonPresenceParams(call, params); err != nil {
			return nil, 0, err
		}
		if params.RoleId == (Id{}) || params.Digest == "" {
			return nil, 0, errDaemonDevicesParams
		}
		rights, err := params.rights()
		return params, rights, err
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTeamRightsPlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamRightsParams{}
				if err := decodeDaemonPresenceParams(call, params); err != nil {
					return nil, err
				}
				if params.RoleId == (Id{}) {
					return nil, errDaemonDevicesParams
				}
				rights, err := params.rights()
				if err != nil {
					return nil, err
				}
				return call.Sidecar.PlanRoleRights(params.RoleId, rights, params.MemberIds, params.Addresses)
			},
		},
		{
			Name:    DaemonMethodTeamRightsChange,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, rights, err := changeOf(call)
				if err != nil {
					return nil, err
				}
				return newDaemonTeamRoleReply(call.Sidecar.SignRoleRights(ctx, params.RoleId, rights, params.MemberIds, params.Addresses, params.Digest,
					SidecarActConfirmed, daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodTeamRightsChangeBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, rights, err := changeOf(call)
				if err != nil {
					return nil, err
				}
				running := call.Sidecar
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindTeamRights, "role/"+params.RoleId.String(),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return running.SignRoleRights(ctx, params.RoleId, rights, params.MemberIds, params.Addresses, params.Digest, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodTeamRightsChangeFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return daemon.heldActs().finishTeamRole(ctx, call, daemonPresenceKindTeamRights)
			},
		},
	}
}
