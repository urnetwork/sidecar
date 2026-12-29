//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// A person's role, and the changes of people that wait for another admin, for a remote-mode app and ur
// (identity_role_change.go; DESIGN-UI TM6, TM7), each the core's own:
//
//	team.roles.plan                          what giving a person a role would do. Signs nothing
//	team.roles.change                        signs that plan, by its digest, under the daemon's own presence prompt: ur's
//	team.roles.change.begin, .finish         the same by §5.8's two calls (daemon_approvals.go), the app's presence key
//	                                         signing the act's bytes between them
//	team.changes.sign                        signs a waiting change, by the digest team.access answered with it: ur's
//	team.changes.sign.begin, .finish         the same by the two calls
//
// The plan is control mode's alone, for the person at the app. The others are Confirm methods, which an agent's shell
// has no confirmation for. The digest is what the person read: a change that would do something else by the time of the
// signature signs nothing (ErrSidecarApprovalChanged). A role that would lose the admin inbox's or the Team record's keys,
// or what was moved into a repo, signs nothing without lose_inboxes (InboxKeysError); the plan names each. One that takes
// a paid seat where the Team has none free signs nothing at all (TeamSeatsError); the plan says that too.

package sidecar

import (
	"context"
)

const (
	DaemonMethodTeamRolesPlan         = "team.roles.plan"
	DaemonMethodTeamRolesChange       = "team.roles.change"
	DaemonMethodTeamRolesChangeBegin  = "team.roles.change.begin"
	DaemonMethodTeamRolesChangeFinish = "team.roles.change.finish"

	DaemonMethodTeamChangesSign       = "team.changes.sign"
	DaemonMethodTeamChangesSignBegin  = "team.changes.sign.begin"
	DaemonMethodTeamChangesSignFinish = "team.changes.sign.finish"
)

// The families of held acts (daemon_approvals.go).
const (
	daemonPresenceKindTeamRoles   = "team.roles.change"
	daemonPresenceKindTeamChanges = "team.changes.sign"
)

// team.roles.plan's params, and the first call's of a change.
type DaemonTeamRoleParams struct {
	Network  string `json:"network,omitempty"`
	MemberId Id     `json:"member_id"`
	// A built-in role's name, as TeamAccess gives it.
	Role string `json:"role"`
	// The address that was shown for the person, empty for one the server's member list gives none. A change that gives
	// them more is refused without it, since the caller then didn't say whom it showed (identity_team_address.go).
	Address *string `json:"address,omitempty"`
	// The change's alone: the plan the person confirmed.
	Digest string `json:"digest,omitempty"`
	// The change's alone: the person read what the plan's inboxes name, and changes the role all the same.
	LoseInboxes bool `json:"lose_inboxes,omitempty"`
}

// The address that was shown for the person, by their member id, nil where the caller didn't say.
func (self *DaemonTeamRoleParams) addresses() map[Id]string {
	if self.Address == nil {
		return nil
	}
	return map[Id]string{self.MemberId: *self.Address}
}

// What `ur admin changes` sends once the person has said yes to a change that was shown.
type DaemonTeamChangeSignParams struct {
	Network    string `json:"network,omitempty"`
	ProposalId string `json:"proposal_id"`
	// By member id, the address that was shown for each person whom the change gives more, as DaemonTeamRoleParams.Address.
	Addresses DaemonTeamAddresses `json:"addresses,omitempty"`
	// The digest of what the person read.
	Digest string `json:"digest"`
}

// What signing did.
type DaemonTeamRoleReply struct {
	// The waiting change's id, in hex, where it takes further signatures.
	ProposalId string `json:"proposal_id,omitempty"`
	// The entry the statement landed at.
	Position uint64 `json:"position,omitempty"`
	// Signed and kept, its post going again.
	Pending bool `json:"pending,omitempty"`
	// The presence check failed, or api refused the statement: nothing was signed, or nothing took effect.
	Refusal *DaemonDeviceRefusal `json:"refusal,omitempty"`
}

// The answer to a change of a role, a presence that was refused among them.
func newDaemonTeamRoleReply(result *SidecarRoleResult, err error) (*DaemonTeamRoleReply, error) {
	if refusal := daemonPresenceRefusal(err); refusal != nil {
		return &DaemonTeamRoleReply{Refusal: refusal}, nil
	}
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, ErrSidecarActState
	}
	return &DaemonTeamRoleReply{ProposalId: result.ProposalId, Position: result.Entry.GetVersion(), Pending: result.Pending}, nil
}

// A second call's answer: what the run did.
func (self *daemonPresenceActs) finishTeamRole(ctx context.Context, call *DaemonCall, kind string) (*DaemonTeamRoleReply, error) {
	params := &DaemonPresenceFinishParams{}
	if err := decodeDaemonPresenceParams(call, params); err != nil {
		return nil, err
	}
	step, err := self.next(ctx, call, kind, params.ActId, params.Evidence, false)
	if err != nil {
		return nil, err
	}
	if step.hold != nil {
		return nil, errDaemonPresenceHeldTwice
	}
	result, _ := step.result.(*SidecarRoleResult)
	return newDaemonTeamRoleReply(result, step.err)
}

// The methods, each on its call's network's Sidecar.
func DaemonTeamRoleMethods(daemon *Daemon) []*DaemonMethod {
	changeOf := func(call *DaemonCall) (*DaemonTeamRoleParams, error) {
		params := &DaemonTeamRoleParams{}
		if err := decodeDaemonPresenceParams(call, params); err != nil {
			return nil, err
		}
		if params.MemberId == (Id{}) || params.Digest == "" {
			return nil, errDaemonDevicesParams
		}
		return params, nil
	}
	signOf := func(call *DaemonCall) (*DaemonTeamChangeSignParams, error) {
		params := &DaemonTeamChangeSignParams{}
		if err := decodeDaemonPresenceParams(call, params); err != nil {
			return nil, err
		}
		if params.ProposalId == "" || params.Digest == "" {
			return nil, errDaemonDevicesParams
		}
		return params, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTeamRolesPlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamRoleParams{}
				if err := decodeDaemonPresenceParams(call, params); err != nil {
					return nil, err
				}
				return call.Sidecar.planRoleChangeWithKeys(ctx, params.MemberId, TeamAccessRoleOf(params.Role), params.addresses())
			},
		},
		{
			Name:    DaemonMethodTeamRolesChange,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := changeOf(call)
				if err != nil {
					return nil, err
				}
				return newDaemonTeamRoleReply(call.Sidecar.signRoleChange(ctx, params.MemberId, TeamAccessRoleOf(params.Role), params.addresses(), params.Digest, params.LoseInboxes,
					SidecarActConfirmed, daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodTeamRolesChangeBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := changeOf(call)
				if err != nil {
					return nil, err
				}
				running := call.Sidecar
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindTeamRoles, "member/"+params.MemberId.String(),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return running.signRoleChange(ctx, params.MemberId, TeamAccessRoleOf(params.Role), params.addresses(), params.Digest, params.LoseInboxes, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodTeamRolesChangeFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return daemon.heldActs().finishTeamRole(ctx, call, daemonPresenceKindTeamRoles)
			},
		},
		{
			Name:    DaemonMethodTeamChangesSign,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := signOf(call)
				if err != nil {
					return nil, err
				}
				return newDaemonTeamRoleReply(call.Sidecar.CosignTeamProposal(ctx, params.ProposalId, params.Addresses, params.Digest, SidecarActConfirmed,
					daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodTeamChangesSignBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := signOf(call)
				if err != nil {
					return nil, err
				}
				running := call.Sidecar
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindTeamChanges, "proposal/"+params.ProposalId,
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return running.CosignTeamProposal(ctx, params.ProposalId, params.Addresses, params.Digest, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodTeamChangesSignFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return daemon.heldActs().finishTeamRole(ctx, call, daemonPresenceKindTeamChanges)
			},
		},
	}
}
