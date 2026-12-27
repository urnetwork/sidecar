//go:build !ios_extension

// GET /network/member-invite-joins with a device's own credential (DESIGN §7.5): the joins of the invites its own member
// made, for a daemon whose person has no app that reads them. api's word lets nobody in: TakeMemberJoins checks each
// join's MAC under the invite's sealed secret, and a person compares the safety number.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
)

// The route as errors name it.
const memberJoinsRoute = "GET /network/member-invite-joins"

// The most joins one read takes, over all its pages.
const memberJoinsMaxCount = 1000

// One page of GET /network/member-invite-joins, in sidecar_id order.
type memberJoinsReply struct {
	UnverifiedJoins []*struct {
		SidecarId Id     `json:"sidecar_id"`
		MemberId  Id     `json:"member_id"`
		InviteId  Id     `json:"invite_id"`
		Mac       []byte `json:"mac"`
	} `json:"unverified_joins"`
	More bool `json:"more,omitempty"`
}

// GET /network/member-invite-joins, all its pages. Pages that don't go up in sidecar_id order, that hold a join with
// no id or no whole MAC, or more joins than one read takes, are not the route's.
func (self *SidecarApi) MemberInviteJoins(ctx context.Context) ([]*SidecarMemberJoin, error) {
	invalid := fmt.Errorf("sidecar api %s: %w", memberJoinsRoute, ErrSidecarApiReply)
	joins := []*SidecarMemberJoin{}
	for after := (Id{}); ; {
		url := self.settings.ApiUrl + "/network/member-invite-joins"
		if after != (Id{}) {
			url += "?after=" + after.String()
		}
		page := &memberJoinsReply{}
		if err := self.sendJson(ctx, &sidecarApiRequest{
			route:     memberJoinsRoute,
			operation: "member_invite_joins",
			method:    "GET",
			url:       url,
			bearer:    true,
		}, nil, page); err != nil {
			return nil, err
		}
		if page.UnverifiedJoins == nil || memberJoinsMaxCount < len(joins)+len(page.UnverifiedJoins) || page.More && len(page.UnverifiedJoins) == 0 {
			return nil, invalid
		}
		for _, join := range page.UnverifiedJoins {
			if join == nil || bytes.Compare(join.SidecarId.Bytes(), after.Bytes()) <= 0 || join.MemberId == (Id{}) || join.InviteId == (Id{}) ||
				len(join.Mac) != sha256.Size {
				return nil, invalid
			}
			after = join.SidecarId
			joins = append(joins, &SidecarMemberJoin{SidecarId: join.SidecarId, MemberId: join.MemberId, InviteId: join.InviteId, Mac: join.Mac})
		}
		if !page.More {
			return joins, nil
		}
	}
}

// Reads every join api lists for the invites this device's member made and takes them. A device that keeps no invite
// asks api nothing, since it could prove none of them.
func (self *Sidecar) ReadMemberJoins(ctx context.Context) ([]*SidecarMemberJoinResult, error) {
	inviteIds, err := self.memberInviteIds()
	if err != nil {
		return nil, err
	}
	joins := []*SidecarMemberJoin{}
	if 0 < len(inviteIds) {
		if self.sidecarApi == nil {
			return nil, ErrSidecarClosed
		}
		if joins, err = self.sidecarApi.MemberInviteJoins(ctx); err != nil {
			return nil, err
		}
	} else if self.authority() == nil {
		return []*SidecarMemberJoinResult{}, nil
	}
	return self.TakeMemberJoins(ctx, joins)
}
