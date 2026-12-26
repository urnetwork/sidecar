// ur daemon's support.erase and support.erase_progress (QD-1761; AN-48; DESIGN-COMPUTE §28.12), the apps' second act
// after support.delete, so a remote Sidecar's app reaches the person's erasure of their own record of a deleted item
// (the root's support_erase.go):
//
//	support.erase           a Confirm method, the person's alone: sent confirmed once the person confirmed it in the
//	                        app's UI, apart from Delete's confirmation; refused to a caller with a harness process
//	                        among its ancestors (§28.6, RECORD.md section 8); answers the core's SupportRecordErasure,
//	                        its erasure_id, state and team_keeps_row
//	support.erase_progress  how far that erasure has gone, the person's read: waiting, erasing, done or failed
//
// `ur support erase <id>` is their form on the terminal: the apps' second question, on /dev/tty, and then how far it is.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control methods of the record's erasure.
const (
	urMethodSupportErase         = "support.erase"
	urMethodSupportEraseProgress = "support.erase_progress"
)

// Adds the erasure's control methods to the daemon's.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSupportEraseMethods)
}

// The erasure methods' params.
type urSupportEraseParams struct {
	Network string `json:"network,omitempty"`
	// erase: the deleted item's entry
	Entry string `json:"entry,omitempty"`
	// erase_progress: the erasure support.erase answered
	ErasureId string `json:"erasure_id,omitempty"`
}

// The erasure methods, over the daemon's hosted networks.
func urSupportEraseMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	// the person's own, at a control session whose caller no hosted network's harness runs above
	personOf := func(ctx context.Context, call *sidecar.DaemonCall) (*urSupportEraseParams, error) {
		if call.Hello == nil || call.Hello.Mode != sidecar.DaemonModeControl || call.Hello.PeerPid <= 0 {
			return nil, errUrSupportPersonOnly
		}
		hosted := []*sidecar.Sidecar{}
		for _, network := range call.Networks {
			hosted = append(hosted, network.Sidecar)
		}
		if call.Sidecar != nil {
			hosted = append(hosted, call.Sidecar)
		}
		for _, running := range hosted {
			if running.HarnessAncestor(ctx, int(call.Hello.PeerPid)) {
				return nil, errUrSupportPersonOnly
			}
		}
		if call.Sidecar == nil {
			return nil, errors.New("no sidecar runs for this network")
		}
		params := &urSupportEraseParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		return params, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodSupportErase,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				if !call.Confirmed {
					return nil, errUrSupportPersonOnly
				}
				erasure, err := call.Sidecar.SupportEraseRecord(ctx, &sidecar.SupportEraseRecordArgs{Entry: params.Entry, Confirmed: true})
				if err != nil {
					return nil, err
				}
				return erasure, nil
			},
		},
		{
			Name:    urMethodSupportEraseProgress,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				erasureId, err := sidecar.ParseId(params.ErasureId)
				if err != nil {
					return nil, sidecar.ErrSupportEraseUnknown
				}
				erasure, err := call.Sidecar.SupportEraseRecordProgress(ctx, erasureId)
				if err != nil {
					return nil, err
				}
				return erasure, nil
			},
		},
	}
}

// ur support erase: the person's own record of an item that support deleted, asked once more, since nothing brings it
// back. It goes on in the daemon where this command ends before it, and the same command again says where it is.
func runUrSupportErase(ctx context.Context, cli *urCli, entry string, network string) error {
	entry = strings.TrimPrefix(entry, "#")
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Your vault still holds your own record of item #%s. Erasing it can't be undone. Erase it?", entry))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	erasure := &sidecar.SupportRecordErasure{}
	if err := cli.callDaemon(ctx, urMethodSupportErase, &urSupportEraseParams{Network: network, Entry: entry}, true, erasure); err != nil {
		if strings.Contains(err.Error(), sidecar.ErrSupportEraseNotDeleted.Error()) {
			// no # in an error: ur covers a text with one whole, as it covers an invite (RedactMemberInvite)
			return fmt.Errorf("item %s is still at URnetwork's support. Delete it there first: ur support delete %s", entry, entry)
		}
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.SupportEraseWait)
	defer cancel()
	params := &urSupportEraseParams{Network: network, ErasureId: erasure.ErasureId.String()}
	for erasure.State == sidecar.SupportEraseStateWaiting || erasure.State == sidecar.SupportEraseStateErasing {
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			cli.printf("%d of %d entries of item #%s are erased. ur goes on by itself while its daemon runs. To see whether it is done: ur support erase %s\n",
				erasure.ErasedCount, erasure.EntryCount, entry, entry)
			return nil
		case <-time.After(cli.settings.SupportEraseInterval):
		}
		next := &sidecar.SupportRecordErasure{}
		if err := cli.callDaemon(ctx, urMethodSupportEraseProgress, params, false, next); err != nil {
			return fmt.Errorf("the erasure began, and ur can't read how far it is: %w", err)
		}
		erasure = next
	}
	if erasure.State != sidecar.SupportEraseStateDone {
		return fmt.Errorf("your record of item %s couldn't be erased: %s. Run this again to erase the rest", entry, sidecar.HarnessSanitizeLine(erasure.Error))
	}
	cli.printf("your record of item #%s is erased\n", entry)
	if 0 < erasure.UnreadCount {
		cli.printf("%d entries of the vault can't be read on this device, so ur can't tell whether they are this item's. They stay.\n", erasure.UnreadCount)
	}
	if erasure.TeamKeepsRow {
		cli.printf("your team's record keeps a line about it until an admin erases it\n")
	}
	return nil
}
