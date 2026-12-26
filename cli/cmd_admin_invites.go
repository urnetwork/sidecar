// ur admin members invites and ur admin members uninvite (DESIGN §7.5; owner decision 1452): the invites nobody accepted
// yet, and one of them taken back. Each is one admin command, so the server says whose invites the person may see: those
// to the roles they may invite somebody as.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The server's code for an invite whose person joined before it was taken back.
const urAdminInviteAccepted = "accepted"

func runUrAdminMemberInvites(ctx context.Context, cli *urCli, options docopt.Opts) error {
	var page any
	if text := urOptionString(options, "--after"); text != "" {
		after, err := sidecar.ParseId(text)
		if err != nil || after == (sidecar.Id{}) {
			return fmt.Errorf("--after takes an invite_id: %q", text)
		}
		page = map[string]any{"after": after}
	}
	command, err := urAdminCommand(http.MethodGet, "/network/member-invites", page)
	if err != nil {
		return err
	}
	result := &struct {
		Invites []struct {
			InviteId   string    `json:"invite_id"`
			Email      string    `json:"email"`
			Role       string    `json:"role"`
			InviterId  string    `json:"inviter_member_id"`
			ExpireTime time.Time `json:"expire_time"`
		} `json:"invites"`
		More bool `json:"more"`
	}{}
	if err := urAdminRun(ctx, cli, options, command, result); err != nil {
		return err
	}
	for _, invite := range result.Invites {
		// an address is what a person typed: no control character of it reaches the terminal
		line := fmt.Sprintf("%s  %s  as %s, until %s", invite.InviteId, sidecar.ApprovalPrintable(invite.Email), strings.ReplaceAll(invite.Role, "_", " "),
			invite.ExpireTime.UTC().Format(time.RFC3339))
		if invite.InviterId != "" {
			line += ", invited by " + invite.InviterId
		}
		cli.printf("%s\n", line)
	}
	switch {
	case len(result.Invites) == 0:
		cli.printf("no invite is open\n")
	case result.More:
		cli.printf("more invites follow: ur admin members invites --after=%s reads the next page, by its own authorization\n",
			result.Invites[len(result.Invites)-1].InviteId)
	default:
		cli.printf("To take one back: ur admin members uninvite <invite_id>\n")
	}
	return nil
}

func runUrAdminMemberUninvite(ctx context.Context, cli *urCli, options docopt.Opts) error {
	inviteId, err := sidecar.ParseId(urOptionString(options, "<invite_id>"))
	if err != nil || inviteId == (sidecar.Id{}) {
		return errors.New("supply the invite's ID, which ur admin members invites lists")
	}
	command, err := urAdminCommand(http.MethodPost, "/network/member-invite-revoke", map[string]any{"invite_id": inviteId})
	if err != nil {
		return err
	}
	err = urAdminRun(ctx, cli, options, command, &struct{}{})
	var refusal *urAdminRefusal
	if errors.As(err, &refusal) && refusal.code == urAdminInviteAccepted {
		return errors.New("the person joined the team already, so the invite can't be taken back. ur admin members remove takes them out")
	}
	if err != nil {
		return err
	}
	cli.printf("the invite is taken back, and its link lets nobody in\n")
	// the link's secret, where this device made the invite: without the server's word it opens nothing, so a daemon that
	// can't be asked is told and is no failure
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMembersInviteForget, &sidecar.DaemonMembersInviteForgetParams{
		Network: urOptionString(options, "--network"), InviteId: inviteId,
	}, true, nil); err != nil {
		fmt.Fprintf(cli.stderr, "What this computer kept of the invite wasn't erased, and goes when the invite would have ended: %v\n", err)
	}
	return nil
}
