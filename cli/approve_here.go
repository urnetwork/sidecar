// An action of ur's own that waits for an approval. Where this computer can ask its person for that approval, with a
// presence key or its own unlock (owner decision 1151), ur asks on the same terminal, so that a person with one computer
// gets through one command. It is ur approve <id> itself (cmd_approve_request.go): the request and its code are shown
// first, the daemon asks, and one request is asked for at a time. Elsewhere, and with no terminal, ur names the command
// and where to run it. This file decides nothing: the daemon says what this device may answer.

package main

import (
	"context"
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

// The command that approves approvalId, and where it runs.
func urApproveWhere(ctx context.Context, cli *urCli, approvalId sidecar.Id) string {
	if urApprovesHere(ctx, cli, approvalId) {
		return "ur approve " + approvalId.String() + " on this computer"
	}
	return "ur approve " + approvalId.String() + " on another approval-capable device"
}

// Asks the person for approvalId on this command's terminal. asked is false where this computer can't ask, or where there
// is no terminal. An error says why nothing was approved.
func urApproveInPlace(ctx context.Context, cli *urCli, approvalId sidecar.Id) (asked bool, err error) {
	if !urApprovesHere(ctx, cli, approvalId) {
		return false, nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return false, nil
	}
	tty.Close()
	// stdout is the answer of the command that waits
	here := *cli
	here.stdout = cli.stderr
	return true, decideUrRequest(ctx, &here, approvalId, docopt.Opts{})
}

// Calls method, whose reply may name the approval it waits for, and once more after the person gave that approval here.
func callUrIdApproved(ctx context.Context, cli *urCli, method string, params *urIdParams, confirmed bool) (*urIdReply, error) {
	reply := &urIdReply{}
	if err := cli.callDaemon(ctx, method, params, confirmed, reply); err != nil || reply.ApprovalId == nil {
		return reply, err
	}
	asked, err := urApproveInPlace(ctx, cli, *reply.ApprovalId)
	if err != nil || !asked {
		return reply, err
	}
	reply = &urIdReply{}
	return reply, cli.callDaemon(ctx, method, params, confirmed, reply)
}
