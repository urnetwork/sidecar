//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The roles that follow groups at the company's sign-in provider, for a remote-mode app and ur (directory_roles.go;
// DESIGN-UI TM8), each the core's own:
//
//	team.directory                           the groups, the roles, and whom they differ for
//	team.directory.follow.plan               what a role's following a group, or none, would do. Signs nothing
//	team.directory.follow                    signs that plan, by its digest, under the daemon's own presence prompt: ur's
//	team.directory.follow.begin, .finish     the same by §5.8's two calls, the app's presence key signing between them
//
// The other steps of a change (directory_roles_steps.go) go by team.access.edit.*, team.rights.* and team.roles.*.

package sidecar

import (
	"context"
)

const (
	DaemonMethodTeamDirectory             = "team.directory"
	DaemonMethodTeamDirectoryFollowPlan   = "team.directory.follow.plan"
	DaemonMethodTeamDirectoryFollow       = "team.directory.follow"
	DaemonMethodTeamDirectoryFollowBegin  = "team.directory.follow.begin"
	DaemonMethodTeamDirectoryFollowFinish = "team.directory.follow.finish"
)

const daemonPresenceKindTeamFollow = "team.directory.follow"

// The params of the four about one role.
type DaemonTeamFollowParams struct {
	Network string `json:"network,omitempty"`
	RoleKey string `json:"role_key"`
	// The group as the policy writes it, empty for none.
	Group string `json:"group"`
	// The change's alone: the plan the person confirmed.
	Digest string `json:"digest,omitempty"`
}

// The methods, each on its call's network's Sidecar.
func DaemonTeamDirectoryMethods(daemon *Daemon) []*DaemonMethod {
	paramsOf := func(call *DaemonCall, changes bool) (*DaemonTeamFollowParams, error) {
		params := &DaemonTeamFollowParams{}
		if err := decodeDaemonPresenceParams(call, params); err != nil {
			return nil, err
		}
		if params.RoleKey == "" || changes && params.Digest == "" {
			return nil, errDaemonDevicesParams
		}
		return params, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTeamDirectory,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				return call.Sidecar.DirectoryRoles(ctx)
			},
		},
		{
			Name:    DaemonMethodTeamDirectoryFollowPlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params, err := paramsOf(call, false)
				if err != nil {
					return nil, err
				}
				return call.Sidecar.PlanRoleFollow(params.RoleKey, params.Group)
			},
		},
		{
			Name:    DaemonMethodTeamDirectoryFollow,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := paramsOf(call, true)
				if err != nil {
					return nil, err
				}
				return newDaemonTeamRoleReply(call.Sidecar.SignRoleFollow(ctx, params.RoleKey, params.Group, params.Digest,
					SidecarActConfirmed, daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodTeamDirectoryFollowBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := paramsOf(call, true)
				if err != nil {
					return nil, err
				}
				running := call.Sidecar
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindTeamFollow, "role/"+params.RoleKey,
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return running.SignRoleFollow(ctx, params.RoleKey, params.Group, params.Digest, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodTeamDirectoryFollowFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return daemon.heldActs().finishTeamRole(ctx, call, daemonPresenceKindTeamFollow)
			},
		},
	}
}
