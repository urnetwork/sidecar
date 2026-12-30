// ur admin members invite (DESIGN §7.5): the invite api makes by a one-command admin token, and the link this device
// makes of it. The daemon says first whether this device may let anybody in, and in which network, which the command
// names, so a sign-in to another one is refused. The link's client-only fragment is added here and never sent to api,
// and the daemon seals what it needs to check the invited person's device before the link is shown, once.

package cli

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const urAdminInviteDefaultDays = 7

// The role a word names, as a person types it: network-admin and "Network admin" are api's network_admin.
func urAdminMemberRole(word string) (bridge.MemberRole, error) {
	word = strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(word)))
	words := []string{}
	for _, role := range slices.Sorted(func(yield func(int32) bool) {
		for value := range bridge.MemberRole_name {
			if !yield(value) {
				return
			}
		}
	}) {
		if bridge.MemberRole(role) == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
			continue
		}
		if urMailRoleWord(bridge.MemberRole(role)) == word {
			return bridge.MemberRole(role), nil
		}
		words = append(words, urMailRoleWord(bridge.MemberRole(role)))
	}
	return 0, fmt.Errorf("--role takes one of %s: %q", strings.Join(words, ", "), word)
}

func runUrAdminMemberInvite(ctx context.Context, cli *urCli, options docopt.Opts) error {
	email, network := urOptionString(options, "<email>"), urOptionString(options, "--network")
	if !strings.Contains(email, "@") {
		return fmt.Errorf("an invite takes the person's email address: %q", email)
	}
	roleWord := "member"
	if text := urOptionString(options, "--role"); text != "" {
		roleWord = text
	}
	role, err := urAdminMemberRole(roleWord)
	if err != nil {
		return err
	}
	expireDays := urAdminInviteDefaultDays
	if text := urOptionString(options, "--expire-days"); text != "" {
		if expireDays, err = strconv.Atoi(text); err != nil {
			return fmt.Errorf("--expire-days takes a number of days: %q", text)
		}
	}
	// before anything is made: an invite of a device that may let nobody in would let nobody in
	inviter := &sidecar.DaemonMembersInviterReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMembersInviter, &sidecar.DaemonMembersParams{Network: network}, false, inviter); err != nil {
		return err
	}
	command, err := urAdminCommand(http.MethodPost, "/network/member-invite", map[string]any{
		"email": email, "role": urMailRoleWord(role), "expire_days": expireDays, "network_id": inviter.NetworkId,
	})
	if err != nil {
		return err
	}
	result := &struct {
		InviteBearer string    `json:"invite_bearer"`
		ExpireTime   time.Time `json:"expire_time"`
	}{}
	// a sign-in to another network runs nothing (cmd_admin_same_network.go)
	if err := urAdminRunOn(ctx, cli, options, command, &urAdminNetwork{networkId: inviter.NetworkId, name: network}, result); err != nil {
		return err
	}
	if result.InviteBearer == "" {
		// a second answer to the same command, whose first was lost: the server keeps no bearer
		return fmt.Errorf("the invite was made, but the answer with its link was lost. Invite %s again. The lost one ends unused", email)
	}
	link, err := inviter.Inviter().Link(result.InviteBearer)
	if err != nil {
		return fmt.Errorf("the invite was made, but its answer holds no link: %w. Invite %s again", err, email)
	}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMembersInviteKeep, &sidecar.DaemonMembersInviteKeepParams{
		Network: inviter.NetworkId.String(), Link: link, Email: email, Role: int32(role), ExpireAtMs: result.ExpireTime.UnixMilli(),
	}, true, nil); err != nil {
		return fmt.Errorf("the invite was made, but this device couldn't keep it, so its link would let nobody in: %w. Invite %s again", err, email)
	}
	cli.printf("%s is invited as %s, until %s. Send this link to them and to nobody else. It isn't shown again:\n\n%s\n\n",
		email, strings.ReplaceAll(roleWord, "_", " "), result.ExpireTime.UTC().Format(time.RFC3339), link)
	cli.printf("They open it in the app, or run: ur login --invite='<link>'\n")
	cli.printf("Their first device then waits for this one. ur approve lists it, with the number you compare.\n")
	return nil
}
