// ur admin members suspend and restore (owner decision 1446; DESIGN.md §7.10's Suspended members): a person's access to
// the Team ended at once and given back, while they stay a member. The server does both alone and the log says nothing of
// them, but it does neither on a sign-in's word: the daemon signs for each after its presence check
// (cmd_admin_member_statement.go). `ur admin members remove` names suspend where the removal of an Owner or Admin has to
// wait, so nobody who was let go keeps their access by that.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// What the members' list says of the Team's admins, by the server's word for how they stand.
var urAdminsStandingLines = map[string][]string{
	"one_left": {
		"An Owner or Admin is gone and their removal is not signed yet. If another admin goes before it is, the Team can't change its admins any more.",
		"Sign it now: ur admin members remove <member_id>",
	},
	"short": {
		"Too few admins are left to sign. The Team, its data and its members go on.",
		"Its admins, their number of signatures and the removals that wait can't be changed any more. For that you need a new Team.",
	},
}

// Why the removal of an Owner or Admin waits, by the server's code.
var urAdminMemberWaits = map[string]string{
	"admins_unsigned": "nobody was removed: an admin who left or was removed still counts in this Team. Sign that first",
	"too_few_admins":  "nobody was removed: without this person, too few admins are left to change the Team's admins. Let somebody else become an Owner or Admin first, or lower the number of signatures",
	"log_unread":      "nobody was removed: the Team's log couldn't be read just now. Please try again",
}

// A removal that waits, with what can be done now.
func urAdminMemberWaitsError(memberId sidecar.Id, refusal *urAdminRefusal) error {
	text := urAdminMemberWaits[refusal.code]
	if text == "" {
		// the server's words are a sentence already
		text = strings.TrimSuffix(refusal.Error(), ".")
	}
	for _, unsigned := range refusal.unsignedMemberIds {
		// an id and nothing else of an answer goes into a command to copy
		if id, err := sidecar.ParseId(unsigned); err == nil {
			text += fmt.Sprintf("\n  ur admin members remove %s", id)
		}
	}
	return fmt.Errorf("%s\nTo end this person's access now: ur admin members suspend %s", text, memberId)
}

func urAdminMemberIdOption(options docopt.Opts) (sidecar.Id, error) {
	text := urOptionString(options, "<member_id>")
	memberId, err := sidecar.ParseId(text)
	if err != nil {
		return sidecar.Id{}, fmt.Errorf("a member is its member_id: %q", text)
	}
	return memberId, nil
}

func runUrAdminMemberSuspend(ctx context.Context, cli *urCli, options docopt.Opts) error {
	memberId, err := urAdminMemberIdOption(options)
	if err != nil {
		return err
	}
	// a computer that can't sign for it asks the person nothing
	acting, err := cli.adminNetwork(ctx, urOptionString(options, "--network"), false)
	if err != nil {
		return fmt.Errorf("nothing changed: %w", err)
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "suspend member %s\n", memberId)
	fmt.Fprint(tty, "  Their access ends now, on all their devices. They stay in the Team, and you can give their access back.\n")
	fmt.Fprint(tty, "  Their devices keep what they already have, and the Team's keys don't change: only a removal does that.\n")
	fmt.Fprint(tty, "  Apps they approved for the Team, and sites they let the Team pay at, have to be approved again.\n")
	tty.Close()
	confirmed, err := confirmOnTty(cli, "end this person's access?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := urAdminMemberSetSuspended(ctx, cli, options, acting, "/network/member-suspend", memberId, true); err != nil {
		return err
	}
	cli.printf("member %s has no access any more; ur admin members restore %s gives it back\n", memberId, memberId)
	return nil
}

func runUrAdminMemberRestore(ctx context.Context, cli *urCli, options docopt.Opts) error {
	memberId, err := urAdminMemberIdOption(options)
	if err != nil {
		return err
	}
	acting, err := cli.adminNetwork(ctx, urOptionString(options, "--network"), false)
	if err != nil {
		return fmt.Errorf("nothing changed: %w", err)
	}
	if err := urAdminMemberSetSuspended(ctx, cli, options, acting, "/network/member-restore", memberId, false); err != nil {
		return err
	}
	cli.printf("member %s has their access again\n", memberId)
	return nil
}

func urAdminMemberSetSuspended(ctx context.Context, cli *urCli, options docopt.Opts, acting *urAdminNetwork, path string, memberId sidecar.Id, suspended bool) error {
	command, err := urAdminCommand("POST", path, map[string]any{"member_id": memberId.String()})
	if err != nil {
		return err
	}
	answer := &struct {
		MemberId  string `json:"member_id"`
		Suspended *bool  `json:"suspended"`
	}{}
	params := &urMemberStatementParams{Network: acting.networkId.String(), Act: "restore", MemberId: &memberId}
	if suspended {
		params.Act = "suspend"
	}
	if err := urAdminRunSigned(ctx, cli, options, command, acting, cli.signMemberStatement(params), answer); err != nil {
		return err
	}
	if answer.MemberId != memberId.String() || answer.Suspended == nil || *answer.Suspended != suspended {
		return errors.New("the server didn't say that it was done. Look at ur admin members before you run this again")
	}
	return nil
}
