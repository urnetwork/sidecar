// An action of ur's own that waits for an approval. Where this computer can ask its person for that approval, with a
// presence key or its own unlock (owner decision 1151), ur asks on the same terminal, so that a person with one computer
// gets through one command. It is ur approve <id> itself (cmd_approve_request.go): the request and its code are shown
// first, the daemon asks, and one request is asked for at a time. Elsewhere, with no terminal, and where the computer
// tried and couldn't ask, ur names the command and where to run it, and what waits goes on waiting. This file decides nothing: the daemon says what this device may answer.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Where a request can be approved, as ur names it after its command.
const (
	urApproveOnThisComputer = "on this computer"
	urApproveElsewhere      = "on another approval-capable device"
	// the daemon doesn't list the request
	urApproveSomewhere = "on this computer or another device that can approve it"
)

// Where the request approvalId can be approved: on this computer, by its person, or elsewhere. What this computer just
// filed reaches the daemon's list a moment later, about a second with hosted storage, so ur waits for it there.
func urApprovePlace(ctx context.Context, cli *urCli, approvalId sidecar.Id) string {
	networks := urApproveNetworks(ctx, cli)
	place := urApproveSomewhere
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.ApprovalSeenWait)
	defer cancel()
	for {
		items, err := urPendingRequests(ctx, cli, networks)
		// one of several networks that can't be asked now need not be the request's
		if err != nil && len(networks) == 1 {
			return urApproveSomewhere
		}
		at := slices.IndexFunc(items, func(item *urRequestItem) bool { return item.ApprovalId != nil && *item.ApprovalId == approvalId })
		if 0 <= at {
			if item := items[at]; (item.Channel == "unlock" || item.Channel == "presence") && slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove) {
				return urApproveOnThisComputer
			}
			if !items[at].AwaitsDisclosure {
				return urApproveElsewhere
			}
			// this computer takes an approval once the line that opens the request is here (urRequestToDecide)
			place = urApproveElsewhere
		}
		select {
		case <-waitCtx.Done():
			return place
		case <-time.After(cli.settings.ApprovalSeenInterval):
		}
	}
}

// The command that approves approvalId, and where it runs.
func urApproveCommand(approvalId sidecar.Id, place string) string {
	return "ur approve " + approvalId.String() + " " + place
}

// urApproveCommand for a request that nobody was asked about yet.
func urApproveWhere(ctx context.Context, cli *urCli, approvalId sidecar.Id) string {
	return urApproveCommand(approvalId, urApprovePlace(ctx, cli, approvalId))
}

// Asks the person for approvalId on this command's terminal. where is "" once they approved it, and else what to run
// instead: nobody was asked, since this computer can't or the command has no terminal, or this computer tried and could
// not ask, which it says first. An error is the person's own no, or the end of ctx.
func urApproveInPlace(ctx context.Context, cli *urCli, approvalId sidecar.Id) (where string, err error) {
	cli.waitedOn = append(cli.waitedOn, approvalId)
	if place := urApprovePlace(ctx, cli, approvalId); place != urApproveOnThisComputer {
		return urApproveCommand(approvalId, place), ctx.Err()
	}
	tty, err := cli.openTty()
	if err != nil {
		return urApproveCommand(approvalId, urApproveOnThisComputer), nil
	}
	tty.Close()
	// stdout is the answer of the command that waits
	here := *cli
	here.stdout = cli.stderr
	err = decideUrRequest(ctx, &here, approvalId, docopt.Opts{})
	if err == nil || ctx.Err() != nil || urPersonSaidNo(err) {
		return "", err
	}
	// the request waits on, and another device can still approve it
	fmt.Fprintf(cli.stderr, "%s\n", sidecar.HarnessSanitizeLine(err.Error()))
	return urApproveCommand(approvalId, urApproveElsewhere), nil
}

// Calls method, whose reply may name the approval it waits for, and once more after the person gave that approval here.
// A reply that still names it says where to give it.
func callUrIdApproved(ctx context.Context, cli *urCli, method string, params *urIdParams, confirmed bool) (*urIdReply, error) {
	reply := &urIdReply{}
	if err := cli.callDaemon(ctx, method, params, confirmed, reply); err != nil || reply.ApprovalId == nil {
		return reply, err
	}
	where, err := urApproveInPlace(ctx, cli, *reply.ApprovalId)
	if err != nil || where != "" {
		reply.approveWhere = where
		return reply, err
	}
	// the approval, too, reaches what the daemon reads a moment after it was given
	approvalId := *reply.ApprovalId
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.ApprovalSeenWait)
	defer cancel()
	for {
		reply = &urIdReply{}
		if err := cli.callDaemon(ctx, method, params, confirmed, reply); err != nil || reply.ApprovalId == nil || *reply.ApprovalId != approvalId {
			return reply, err
		}
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return reply, ctx.Err()
			}
			return reply, errUrApprovalUnseen
		case <-time.After(cli.settings.ApprovalSeenInterval):
		}
	}
}

var errUrApprovalUnseen = errors.New("you approved it, and this computer hasn't read that back yet. Run the same command again in a moment")
