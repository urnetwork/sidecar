//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"context"
	"encoding/base32"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Lets device in as the first one of memberId, a person inviter's person invited: inviter makes the link, device asks
// by it, and one yes at inviter admits both. No other admission of a member's first device is signed.
func testLetFirstDeviceIn(ctx context.Context, net *sidecartest.Net, inviter *sidecar.Sidecar, device *sidecar.Sidecar, memberId sidecar.Id) error {
	api, err := net.Api()
	if err != nil {
		return err
	}
	from, err := inviter.Inviter()
	if err != nil {
		return err
	}
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	link, err := from.Link("ur-invite-" + encoding.EncodeToString(sidecar.NewId().Bytes()) + "-" + encoding.EncodeToString([]byte(strings.Repeat("a", 32))))
	if err != nil {
		return err
	}
	if err := inviter.KeepMemberInvite(link, "person@example.com", bridge.MemberRole_MEMBER_ROLE_MEMBER, net.Clock().Now().Add(24*time.Hour)); err != nil {
		return err
	}
	invite, err := sidecar.ParseMemberInvite(link, nil)
	if err != nil {
		return err
	}
	if err := device.AskToJoin(ctx, invite, memberId, false); err != nil {
		return err
	}
	join := api.InviteJoin(device.Identity().SidecarId)
	if join == nil {
		return errors.New("api holds no join of the device")
	}
	taken, err := inviter.TakeMemberJoins(ctx, []*sidecar.SidecarMemberJoin{{SidecarId: join.SidecarId, MemberId: memberId, InviteId: join.InviteId, Mac: join.Mac}})
	if err != nil {
		return err
	}
	if taken[0].Err != nil {
		return taken[0].Err
	}
	return inviter.DecideApproval(ctx, *taken[0].ApprovalId, sidecar.SidecarDecisionApprove, sidecar.SidecarActConfirmed, nil)
}
