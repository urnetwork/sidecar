//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The Team pages' reads and changes for a remote-mode app, whose own process holds no config (team_access.go,
// team_access_check.go, acl_attach_switch.go; DESIGN-UI TM5 to TM7), each the core's own.
//
//	team.access                a TeamAccess: roles with their holders, rules, devices with their addresses, waiting
//	                           statements
//	team.access.check          a TeamAccessAnswer to one TeamAccessQuestion
//	team.access.sessions.plan  what turning the switch for people's own Bot sessions would change
//	team.access.sessions.save  Confirm: turns it as that plan said, by its digest
//	team.access.taken.see      Confirm: the person looked at the rules that a start of this device took as it found them
//
// They hold people's addresses and an admin's own words, so control mode's alone, for the person at the app. The save is
// refused under an agent of any network the daemon hosts.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const (
	DaemonMethodTeamAccess      = "team.access"
	DaemonMethodTeamAccessCheck = "team.access.check"

	DaemonMethodTeamSessionsPlan = "team.access.sessions.plan"
	DaemonMethodTeamSessionsSave = "team.access.sessions.save"

	DaemonMethodTeamRulesTakenSee = "team.access.taken.see"
)

// What a Team access call takes when it needs only the network.
type DaemonTeamAccessParams struct {
	Network string `json:"network,omitempty"`
}

// A question to check against the Team's access rules.
type DaemonTeamAccessCheckParams struct {
	Network  string              `json:"network,omitempty"`
	Question *TeamAccessQuestion `json:"question"`
}

// The rules taken that the person looked at, up to a config version.
type DaemonTeamRulesTakenSeeParams struct {
	Network string `json:"network,omitempty"`
	Version uint64 `json:"version"`
}

// The sessions switch to preview.
type DaemonTeamSessionsPlanParams struct {
	Network string `json:"network,omitempty"`
	On      bool   `json:"on"`
}

// An AclAttachPlan.
type DaemonTeamSessionsPlanReply struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	// What the save names, hex; empty where the switch already stands so.
	Digest string `json:"digest,omitempty"`
	// This device shows the change and can't save it.
	PreviewOnly bool `json:"preview_only,omitempty"`
	// What the save leaves out, its signers or pushers not ones who may change it, and what others pushed that it
	// publishes too (AclSavePlan).
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
	Pending []*ConfigLeftOutRecord `json:"pending,omitempty"`
}

// The sessions switch to save, with the digest of its preview.
type DaemonTeamSessionsSaveParams struct {
	Network string `json:"network,omitempty"`
	On      bool   `json:"on"`
	Digest  string `json:"digest"`
}

// Where the saved change landed and the records it left out.
type DaemonTeamSessionsSaveReply struct {
	N       uint64                 `json:"n"`
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
}

// The wire form of a planned change, with a digest only when there is something to save.
func newDaemonTeamSessionsPlanReply(change *AclAttachPlan) *DaemonTeamSessionsPlanReply {
	reply := &DaemonTeamSessionsPlanReply{From: change.From, To: change.To, Added: append([]string{}, change.Added...), Removed: append([]string{}, change.Removed...)}
	if change.Save != nil {
		reply.Digest, reply.PreviewOnly = hex.EncodeToString(change.Save.Digest[:]), change.Save.PreviewOnly
		reply.LeftOut, reply.Pending = change.Save.LeftOut, change.Save.Pending
	}
	return reply
}

// Params that say nothing this method reads.
func decodeDaemonTeamAccessParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if decoder.Decode(params) != nil {
		return ErrTeamAccessQuestion
	}
	return nil
}

// The methods, each on its call's network's Sidecar. hosted lists the daemon's networks.
func DaemonTeamAccessMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTeamAccess,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				if err := decodeDaemonTeamAccessParams(call, &DaemonTeamAccessParams{}); err != nil {
					return nil, err
				}
				return call.Sidecar.ReadTeamAccess(ctx)
			},
		},
		{
			Name:    DaemonMethodTeamAccessCheck,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamAccessCheckParams{}
				if err := decodeDaemonTeamAccessParams(call, params); err != nil {
					return nil, err
				}
				return call.Sidecar.CheckTeamAccess(params.Question)
			},
		},
		{
			Name:    DaemonMethodTeamSessionsPlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamSessionsPlanParams{}
				if err := decodeDaemonTeamAccessParams(call, params); err != nil {
					return nil, err
				}
				change, err := call.Sidecar.PlanAclAttach(ctx, params.On)
				if err != nil {
					return nil, err
				}
				return newDaemonTeamSessionsPlanReply(change), nil
			},
		},
		{
			Name:    DaemonMethodTeamSessionsSave,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed || harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamSessionsSaveParams{}
				if err := decodeDaemonTeamAccessParams(call, params); err != nil {
					return nil, err
				}
				digest, err := hex.DecodeString(params.Digest)
				if err != nil || len(digest) != sha256.Size {
					return nil, ErrAclSaveUnconfirmed
				}
				reply := &DaemonTeamSessionsSaveReply{}
				reply.LeftOut, err = call.Sidecar.ConfigSaveLeftOut(func() error {
					pin, err := call.Sidecar.SaveAclAttach(ctx, params.On, [sha256.Size]byte(digest), SidecarActConfirmed)
					reply.N = pin.GetVersion()
					return err
				})
				if err != nil {
					return nil, err
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodTeamRulesTakenSee,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed || harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamRulesTakenSeeParams{}
				if err := decodeDaemonTeamAccessParams(call, params); err != nil {
					return nil, err
				}
				return struct{}{}, call.Sidecar.SeeRulesTaken(ctx, params.Version, SidecarActConfirmed)
			},
		},
	}
}
