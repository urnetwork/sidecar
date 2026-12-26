// A call that waits for the person's approval, asked for in place and then made once more: what a command does that the
// daemon's gate holds, where the same call finds the approval once it is given. A command that asks its daemon again by
// itself until the decision lands takes askUrApproval alone.

package cli

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
)

// Makes call, which answers the approval it waits for or nil, and once more after the person gave that approval here.
// where says how to approve it where it waits on, "" where the call was made.
func callUrApproved(ctx context.Context, cli *urCli, call func() (*sidecar.Id, error)) (where string, err error) {
	approvalId, err := call()
	if err != nil || approvalId == nil {
		return "", err
	}
	if where, err := urApproveInPlace(ctx, cli, *approvalId); err != nil || where != "" {
		return where, err
	}
	// the approval reaches what the daemon reads a moment after it was given
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.ApprovalSeenWait)
	defer cancel()
	for {
		next, err := call()
		if err != nil || next == nil {
			return "", err
		}
		if *next != *approvalId {
			return urApproveWhere(ctx, cli, *next), nil
		}
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", errUrApprovalUnseen
		case <-time.After(cli.settings.ApprovalSeenInterval):
		}
	}
}

// Asks the person for approvalId here, before a command that waits for the decision goes on waiting. Where nobody was
// asked it says where to give it. An error is the person's own no, or the end of ctx.
func askUrApproval(ctx context.Context, cli *urCli, approvalId sidecar.Id) error {
	where, err := urApproveInPlace(ctx, cli, approvalId)
	if err == nil && where != "" {
		cli.printf("approval pending: run %s; waiting\n", where)
	}
	return err
}
