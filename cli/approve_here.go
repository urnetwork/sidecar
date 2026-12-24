// An action of ur's own that waits for an approval. Where this computer can ask its person for that approval, with a
// presence key or its own unlock (owner decision 1151), ur asks on the same terminal, so that a person with one computer
// gets through one command. It is ur approve <id> itself (cmd_approve_request.go): the request and its code are shown
// first, the daemon asks, and one request is asked for at a time. Elsewhere, with no terminal, and where the computer
// tried and couldn't ask, ur names the command and where to run it, and what waits goes on waiting. This file decides nothing: the daemon says what this device may answer.

package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Whether this computer's person can approve the request approvalId here.
func urApprovesHere(ctx context.Context, cli *urCli, approvalId sidecar.Id) bool {
	items, err := urPendingRequests(ctx, cli)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(items, func(item *urRequestItem) bool {
		return item.ApprovalId != nil && *item.ApprovalId == approvalId && (item.Channel == "unlock" || item.Channel == "presence") &&
			slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove)
	})
}

// The command that approves approvalId, and where it runs: on this computer, or on another device.
func urApproveCommand(approvalId sidecar.Id, here bool) string {
	if here {
		return "ur approve " + approvalId.String() + " on this computer"
	}
	return "ur approve " + approvalId.String() + " on another approval-capable device"
}

// urApproveCommand for a request that nobody was asked about yet.
func urApproveWhere(ctx context.Context, cli *urCli, approvalId sidecar.Id) string {
	return urApproveCommand(approvalId, urApprovesHere(ctx, cli, approvalId))
}

// Asks the person for approvalId on this command's terminal. where is "" once they approved it, and else what to run
// instead: nobody was asked, since this computer can't or the command has no terminal, or this computer tried and could
// not ask, which it says first. An error is the person's own no, or the end of ctx.
func urApproveInPlace(ctx context.Context, cli *urCli, approvalId sidecar.Id) (where string, err error) {
	if !urApprovesHere(ctx, cli, approvalId) {
		return urApproveCommand(approvalId, false), nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return urApproveCommand(approvalId, true), nil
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
	return urApproveCommand(approvalId, false), nil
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
	reply = &urIdReply{}
	return reply, cli.callDaemon(ctx, method, params, confirmed, reply)
}
