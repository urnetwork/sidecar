// ur disconnect --all (DESIGN-COMPUTE §15.1, §25.7's Leave and removal row, §30.6's A member who leaves row; DESIGN F9;
// QD-1629, QD-1773): the person's own Leave from the terminal, over the daemon's connections.leave.plan and
// connections.leave. Everything it would end is shown first, each connected service with the calendar links that go with
// it, then each plan login; the person says yes on /dev/tty; then the Confirm method ends what was shown and nothing it did
// not show. A login the provider would not end is shown with its outcome, and the person is asked again whether to go on
// anyway. It ends the person's logins and no membership: an Admin removes a member (DESIGN F9), and a removal ends no login.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The person answered other than yes.
var errUrDisconnectAllNotDone = errors.New("nothing was disconnected: every connection and login stands")

// Some logins stand after a leave the person did not take further.
var errUrDisconnectAllPartly = errors.New("not every login was ended: run ur disconnect --all again")

// ur disconnect --all: see the file header.
func runUrDisconnectAll(ctx context.Context, cli *urCli, network string) error {
	plan := &sidecar.ConnectionLeavePlan{}
	if err := callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsLeavePlan, &sidecar.DaemonConnectionsParams{Network: network}, false, plan); err != nil {
		return err
	}
	repoIds := plan.RepoIds()
	if len(repoIds) == 0 {
		cli.printf("no connected service and no plan login of yours to end\n")
		printUrDisconnectAllLinks(cli, plan.Links)
		return nil
	}
	for _, connection := range plan.Connections {
		printUrDisconnectPlan(cli, connection)
	}
	for _, login := range plan.Plans {
		cli.printf("plan        %s as %s: %s\n", sidecar.HarnessSanitizeLine(login.PlanId), sidecar.HarnessSanitizeLine(login.Account), urPlanEndHow(login.How))
	}
	printUrDisconnectAllLinks(cli, plan.Links)
	yes, err := confirmOnTty(cli, "End all of these on all your devices, as you leave this network?")
	if err != nil {
		return err
	}
	if !yes {
		return errUrDisconnectAllNotDone
	}
	params := &sidecar.DaemonConnectionLeaveParams{Network: network, RepoIds: repoIds, LinkRepoIds: plan.LinkRepoIds()}
	left := &sidecar.ConnectionLeaving{}
	err = callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsLeave, params, true, left)
	var refusal *urConnectionRefusalError
	if errors.As(err, &refusal) && refusal.left != nil && refusal.refusal.Code == sidecar.DaemonConnectionCodeNotRevoked {
		printUrDisconnectAll(cli, refusal.left)
		anyway, confirmErr := confirmOnTty(cli, "A login could not be ended at its provider, which may still answer it until it lapses. Remove it here anyway?")
		if confirmErr != nil {
			return confirmErr
		}
		if !anyway {
			return errUrDisconnectAllPartly
		}
		params.Anyway = true
		left = &sidecar.ConnectionLeaving{}
		err = callUrConnections(ctx, cli, sidecar.DaemonMethodConnectionsLeave, params, true, left)
	}
	if errors.As(err, &refusal) && refusal.left != nil {
		printUrDisconnectAll(cli, refusal.left)
	}
	if err != nil {
		return err
	}
	printUrDisconnectAll(cli, left)
	printUrDisconnectAllLinks(cli, left.Links)
	cli.printf("You are still a member of this network until an Admin removes you.\n")
	return nil
}

// What came of each connection and each plan login.
func printUrDisconnectAll(cli *urCli, left *sidecar.ConnectionLeaving) {
	for _, disconnected := range left.Connections {
		printUrDisconnected(cli, disconnected)
	}
	for _, ended := range left.Plans {
		planId := sidecar.HarnessSanitizeLine(ended.PlanId)
		switch {
		case ended.NoCopy:
			cli.printf("not ended   %s: this device holds no copy of its login yet; end it from another of your devices\n", planId)
		case !ended.Deleted:
			cli.printf("not ended   %s: its company did not end the login; no device of yours uses it\n", planId)
		case ended.How == sidecar.PlanEndPage:
			cli.printf("Disconnected %s.\nRemove the app on the company's connected apps page to end its access there.\n", planId)
		default:
			cli.printf("Disconnected %s.\n", planId)
		}
	}
}

// The calendar links whose app passwords or addresses only the person can end, at their providers.
func printUrDisconnectAllLinks(cli *urCli, links []*sidecar.CalendarLinkToReplace) {
	for _, link := range links {
		if link == nil || link.Link == nil {
			continue
		}
		revoke := link.Revoke
		if revoke == "" {
			// an ics address has no page: its provider resets it
			revoke = "reset its address at its provider"
		}
		cli.printf("calendar link %s: %s\n", sidecar.HarnessSanitizeLine(link.Link.Label), sidecar.HarnessSanitizeLine(revoke))
	}
}

// How a plan's login ends, in words.
func urPlanEndHow(how sidecar.PlanEndHow) string {
	switch how {
	case sidecar.PlanEndRevoked:
		return "ended at the company from this device"
	case sidecar.PlanEndPage:
		return "removed here; valid at the company until you remove the app on its page"
	}
	return sidecar.HarnessSanitizeLine(string(how))
}
