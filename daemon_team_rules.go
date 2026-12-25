//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The changes of a Team's access rules for a remote-mode app (acl_policy_edit_plan.go; DESIGN-UI TM6, TM7), beside the
// Team pages' reads (daemon_team_access.go).
//
//	team.access.edit.plan  what a person's edits would change: an AclPolicyEditPlan, the core's own
//	team.access.edit.save  Confirm: saves them as that plan said, by its digest
//
// Control mode's alone, for the person at the app: the plan names people, and the save is refused under an agent of any
// network the daemon hosts.

package sidecar

import (
	"context"
)

const (
	DaemonMethodTeamRulesPlan = "team.access.edit.plan"
	DaemonMethodTeamRulesSave = "team.access.edit.save"
)

type DaemonTeamRulesParams struct {
	Network string            `json:"network,omitempty"`
	Editing *AclPolicyEditing `json:"editing"`
	// the save's: the plan's
	Digest string `json:"digest,omitempty"`
}

type DaemonTeamRulesSaveReply struct {
	N       uint64                 `json:"n"`
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
}

// The methods, each on its call's network's Sidecar. hosted lists the daemon's networks.
func DaemonTeamRulesMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	read := func(call *DaemonCall) (*DaemonTeamRulesParams, error) {
		params := &DaemonTeamRulesParams{}
		if err := decodeDaemonTeamAccessParams(call, params); err != nil {
			return nil, err
		}
		if params.Editing == nil {
			return nil, ErrAclPolicyEdit
		}
		for _, network := range hosted() {
			params.Editing.Networks = append(params.Editing.Networks, network.Sidecar)
		}
		return params, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTeamRulesPlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params, err := read(call)
				if err != nil {
					return nil, err
				}
				return call.Sidecar.PlanAclPolicyEdits(ctx, params.Editing)
			},
		},
		{
			Name:    DaemonMethodTeamRulesSave,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed || harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
					return nil, ErrSidecarActMode
				}
				params, err := read(call)
				if err != nil {
					return nil, err
				}
				reply := &DaemonTeamRulesSaveReply{}
				reply.LeftOut, err = call.Sidecar.ConfigSaveLeftOut(func() error {
					pin, err := call.Sidecar.SaveAclPolicyEdits(ctx, params.Editing, params.Digest, SidecarActConfirmed)
					reply.N = pin.GetVersion()
					return err
				})
				if err != nil {
					return nil, err
				}
				return reply, nil
			},
		},
	}
}
