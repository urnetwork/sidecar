// ur storage unsaved (owner decision 1458): the changes made on this device that the storage didn't take, with why; a copy
// of one as a file, another try, and discarding one for good. A try never writes over a newer version: the file goes beside
// it, under a name that says when and on which device it was written. Each act is the person's: the command they typed is the
// yes for a copy and a try, discarding asks on /dev/tty, and an agent's call is refused.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Why a change wasn't saved, in ur's words.
func urUnsavedReasonText(change *sidecar.DaemonStorageUnsavedChange) string {
	switch sidecar.EvsQueueReason(change.Reason) {
	case sidecar.EvsQueueReasonNewer:
		return "the file has a newer version"
	case sidecar.EvsQueueReasonBase:
		return "an earlier change of the same file wasn't saved"
	case sidecar.EvsQueueReasonAccess:
		return "you or this device may no longer write there"
	case sidecar.EvsQueueReasonGone:
		return "the place it was written to is gone"
	case sidecar.EvsQueueReasonUncertain:
		return "it was sent, and whether it arrived can't be told any more"
	case sidecar.EvsQueueReasonContent:
		return "its content can't be read on this device any more"
	}
	return fmt.Sprintf("the storage doesn't take it (%s)", change.Code)
}

// What a change is of, in ur's words.
func urUnsavedWhatText(change *sidecar.DaemonStorageUnsavedChange) string {
	size := urStorageSizeText(change.ByteCount)
	switch {
	case change.Kind == string(sidecar.EvsQueueKeptMail):
		return "a message to send, " + size
	case change.Kind == string(sidecar.EvsQueueKeptDeposit):
		return "something left for somebody else, " + size
	case change.Remove:
		return change.Path + ", deleted"
	}
	return change.Path + ", " + size
}

// One change and what can be done about it.
func urUnsavedLines(change *sidecar.DaemonStorageUnsavedChange) []string {
	who := "written"
	if change.AgentId != nil {
		who = "written by an agent"
	}
	acts := []string{}
	if change.CanSave {
		acts = append(acts, "save")
	}
	switch {
	case change.CanRetry && change.RetryBeside:
		acts = append(acts, "retry, which saves it beside the newer version")
	case change.CanRetry && change.Reason == string(sidecar.EvsQueueReasonUncertain):
		acts = append(acts, "retry, and then it may arrive twice")
	case change.CanRetry:
		acts = append(acts, "retry")
	}
	lines := []string{
		fmt.Sprintf("%s: %s", change.Id, urUnsavedWhatText(change)),
		fmt.Sprintf("  %s here on %s, not saved: %s", who, time.UnixMilli(change.MadeMs).Format("2006-01-02 15:04"), urUnsavedReasonText(change)),
		"  you can: " + strings.Join(append(acts, "discard"), "; "),
	}
	if change.SaveRecorded {
		lines = append(lines, "  no copy can be saved: opening a file of this folder is recorded, and that needs the storage to have it")
	}
	return lines
}

// Calls one of the methods; a refusal is an error in words.
func callUrStorageUnsaved(ctx context.Context, cli *urCli, method string, params *sidecar.DaemonStorageUnsavedParams, confirmed bool) (*sidecar.DaemonStorageUnsavedReply, error) {
	reply := &sidecar.DaemonStorageUnsavedReply{}
	if err := cli.callDaemon(ctx, method, params, confirmed, reply); err != nil {
		return nil, err
	}
	if reply.Refusal == nil {
		return reply, nil
	}
	switch reply.Refusal.Code {
	case sidecar.DaemonStorageUnsavedAbsent:
		return nil, errors.New("no such change is kept here: ur storage unsaved lists them")
	case sidecar.DaemonStorageUnsavedAct:
		return nil, errors.New("that can't be done with this change: ur storage unsaved says what can")
	}
	return nil, urStorageRefusalError(reply.Refusal)
}

// ur storage unsaved, and its three acts.
func runUrStorageUnsaved(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	params := &sidecar.DaemonStorageUnsavedParams{Network: network}
	list := func() (*sidecar.DaemonStorageUnsavedReply, error) {
		return callUrStorageUnsaved(ctx, cli, sidecar.DaemonMethodStorageUnsaved, &sidecar.DaemonStorageUnsavedParams{Network: network}, false)
	}
	if id := urOptionString(options, "<id>"); id != "" {
		parsed, err := sidecar.ParseId(id)
		if err != nil {
			return fmt.Errorf("%q is no change's id: ur storage unsaved lists them", id)
		}
		params.Id = parsed
	}
	switch {
	case urOptionBool(options, "save"):
		dir, err := urStorageAbsoluteDir(urOptionString(options, "<dir>"))
		if err != nil {
			return err
		}
		params.Dir = dir
		reply, err := callUrStorageUnsaved(ctx, cli, sidecar.DaemonMethodStorageUnsavedSave, params, true)
		if err != nil {
			return err
		}
		cli.printf("saved as %s\n", reply.Path)
		return nil
	case urOptionBool(options, "retry"):
		reply, err := callUrStorageUnsaved(ctx, cli, sidecar.DaemonMethodStorageUnsavedRetry, params, true)
		if err != nil {
			return err
		}
		switch {
		case reply.Beside:
			cli.printf("the newer version stays: this one goes beside it as %s\n", reply.Path)
		case reply.Queued:
			cli.printf("it is tried again\n")
		default:
			cli.printf("saved\n")
		}
		return nil
	case urOptionBool(options, "discard"):
		reply, err := list()
		if err != nil {
			return err
		}
		for _, change := range reply.Changes {
			if change.Id != params.Id {
				continue
			}
			confirmed, err := confirmOnTty(cli, fmt.Sprintf("Discard this change for good (%s)? It isn't saved anywhere else.", urUnsavedWhatText(change)))
			if err != nil {
				return err
			}
			if !confirmed {
				cli.printf("nothing changed\n")
				return nil
			}
			if _, err := callUrStorageUnsaved(ctx, cli, sidecar.DaemonMethodStorageUnsavedDiscard, params, true); err != nil {
				return err
			}
			cli.printf("discarded\n")
			return nil
		}
		return errors.New("no such change is kept here: ur storage unsaved lists them")
	}
	reply, err := list()
	if err != nil {
		return err
	}
	if 0 < reply.Waiting {
		cli.printf("%d still wait to be saved\n", reply.Waiting)
	}
	if len(reply.Changes) == 0 {
		cli.printf("no change made here was turned down\n")
		return nil
	}
	for _, change := range reply.Changes {
		for _, line := range urUnsavedLines(change) {
			cli.printf("%s\n", line)
		}
	}
	cli.printf("They stay on this device until you decide: ur storage unsaved save <id> <dir>, retry <id> or discard <id>\n")
	return nil
}
