// ur storage conflicts: what was written on this device while the storage's device was away and didn't get there, because the
// file changed there too or the storage refused it for good (storage_conflicts.go; DESIGN.md §11.11's queue row; owner
// decisions 1458 and 1466). It stays on this device until the person decides:
//
//	ur storage conflicts                 each such file, and each message, with why, its versions, and the id the others take
//	ur storage conflicts save <id> <dir> the versions there are as files in a folder. Nothing changes
//	ur storage conflicts take <id> mine|theirs|both
//	                                     for a file that changed there too, asked y/N on the terminal with what it gives up:
//	                                     mine writes this device's version over the other, theirs deletes this device's, both
//	                                     writes this device's beside the other as a copy
//	ur storage conflicts again <id>      for a refused one: sends it once more. It never writes over a newer version of a file,
//	                                     and one that may arrive twice is asked about first
//	ur storage conflicts delete <id>     for a refused one, asked the same way: deletes what was written here
//
// All of them are the person's alone: an agent's shell is refused each by its row (daemon_method_rules.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Runs the part of ur storage conflicts its words name.
func runUrStorageConflicts(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	if !urOptionBool(options, "save") && !urOptionBool(options, "take") && !urOptionBool(options, "again") && !urOptionBool(options, "delete") {
		reply, err := callUrStorageConflicts(ctx, cli, sidecar.DaemonMethodStorageConflicts, &sidecar.DaemonStorageConflictParams{Network: network}, false)
		if err != nil {
			return err
		}
		for _, line := range urStorageConflictLines(reply.Conflicts) {
			cli.printf("%s\n", line)
		}
		return nil
	}
	queueId, err := sidecar.ParseId(urOptionString(options, "<id>"))
	if err != nil {
		return errors.New("ur storage conflicts names each file's id")
	}
	if urOptionBool(options, "save") {
		// the daemon has another working directory
		dir, err := filepath.Abs(urOptionString(options, "<dir>"))
		if err != nil {
			return err
		}
		reply, err := callUrStorageConflicts(ctx, cli, sidecar.DaemonMethodStorageConflictsSave,
			&sidecar.DaemonStorageConflictParams{Network: network, QueueId: queueId, Dir: dir}, false)
		if err != nil {
			return err
		}
		for _, file := range reply.Files {
			cli.printf("saved %s\n", urSearchSafe(file))
		}
		if len(reply.Files) == 0 {
			cli.printf("there is nothing to save: that change deleted the file, or its versions can't be read now\n")
		}
		return nil
	}
	for _, take := range []string{
		sidecar.EvsConflictAgain, sidecar.EvsConflictDelete, sidecar.EvsConflictMine, sidecar.EvsConflictTheirs, sidecar.EvsConflictBoth,
	} {
		if urOptionBool(options, take) {
			return runUrStorageConflictTake(ctx, cli, network, queueId, take)
		}
	}
	return errors.New("choose mine, theirs or both")
}

// The choice, on the versions as they are now: what the person is asked names them, and the daemon refuses it once the
// file has moved past them.
func runUrStorageConflictTake(ctx context.Context, cli *urCli, network string, queueId sidecar.Id, take string) error {
	listed, err := callUrStorageConflicts(ctx, cli, sidecar.DaemonMethodStorageConflicts, &sidecar.DaemonStorageConflictParams{Network: network}, false)
	if err != nil {
		return err
	}
	for _, conflict := range listed.Conflicts {
		if conflict.QueueId != queueId {
			continue
		}
		question, err := urStorageConflictQuestion(conflict, take)
		if err != nil {
			return err
		}
		if question != "" {
			confirmed, err := confirmOnTty(cli, question)
			if err != nil {
				return err
			}
			if !confirmed {
				cli.printf("nothing changed\n")
				return nil
			}
		}
		params := &sidecar.DaemonStorageConflictParams{Network: network, QueueId: queueId, Take: take}
		if conflict.Theirs != nil {
			version := conflict.Theirs.Version
			params.Version = &version
		}
		reply, err := callUrStorageConflicts(ctx, cli, sidecar.DaemonMethodStorageConflictsTake, params, true)
		if err != nil {
			return err
		}
		switch {
		case take == sidecar.EvsConflictTheirs, take == sidecar.EvsConflictDelete:
			cli.printf("this device's version is deleted\n")
		case reply.Queued && reply.Path == "":
			cli.printf("it waits to be sent again\n")
		case reply.Queued:
			cli.printf("%s waits to be sent to the storage\n", urSearchSafe(reply.Path))
		case take == sidecar.EvsConflictAgain && reply.Path == "":
			cli.printf("it was sent\n")
		case take == sidecar.EvsConflictBoth:
			cli.printf("this device's version is now %s\n", urSearchSafe(reply.Path))
		default:
			cli.printf("%s is now as this device had it\n", urSearchSafe(reply.Path))
		}
		return nil
	}
	return errors.New("nothing is left to choose for that file")
}

// One of the three calls, a refusal as ur's error.
func callUrStorageConflicts(ctx context.Context, cli *urCli, method string, params *sidecar.DaemonStorageConflictParams, confirmed bool) (*sidecar.DaemonStorageConflictsReply, error) {
	reply := &sidecar.DaemonStorageConflictsReply{}
	if err := cli.callDaemon(ctx, method, params, confirmed, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, urStorageRefusalError(reply.Refusal)
	}
	return reply, nil
}

// Each file with its versions, or why it was refused, then how to go on with those there are.
func urStorageConflictLines(conflicts []*sidecar.DaemonStorageConflict) []string {
	if len(conflicts) == 0 {
		return []string{"everything written here is in the storage, or waits to be sent there"}
	}
	lines := []string{}
	changed, refused, again := false, false, false
	for _, conflict := range conflicts {
		where := "repository " + conflict.RepoId.String()
		if conflict.Ref != "" {
			where += ", " + urSearchSafe(conflict.Ref)
		}
		lines = append(lines, fmt.Sprintf("%s  %s  (%s)", conflict.QueueId, urStorageConflictName(conflict), where))
		lines = append(lines, urStorageConflictVersions(conflict)...)
		if conflict.Reason == sidecar.EvsUnsettledReasonChanged {
			changed = true
		} else {
			refused = true
			again = again || slices.Contains(conflict.Choices, sidecar.EvsConflictAgain)
		}
	}
	lines = append(lines, "ur storage conflicts save <id> <dir> saves the versions there are as files")
	if changed {
		lines = append(lines, "ur storage conflicts take <id> mine, theirs or both chooses for a file with two versions")
	}
	if again {
		lines = append(lines, "ur storage conflicts again <id> sends a refused one once more, and never over a newer version")
	}
	if refused {
		lines = append(lines, "ur storage conflicts delete <id> deletes a refused one from this device, the only place that has it")
	}
	return lines
}

// What a conflict is of, by the file's name or in words.
func urStorageConflictName(conflict *sidecar.DaemonStorageConflict) string {
	switch conflict.Kind {
	case sidecar.EvsUnsettledKindMail:
		return "a message to send"
	case sidecar.EvsUnsettledKindDeposit:
		return "something left for somebody else"
	}
	return urSearchSafe(conflict.Path)
}

// A conflict's lines under its name: this device's version, then the store's or why it was refused.
func urStorageConflictVersions(conflict *sidecar.DaemonStorageConflict) []string {
	mine := "  mine:    " + urStorageConflictMine(conflict)
	if conflict.Reason == sidecar.EvsUnsettledReasonChanged {
		return []string{mine, "  theirs:  " + urStorageConflictTheirs(conflict)}
	}
	return []string{mine, "  refused: " + urStorageConflictRefused(conflict)}
}

// Why a change was refused, in words.
func urStorageConflictRefused(conflict *sidecar.DaemonStorageConflict) string {
	switch conflict.Reason {
	case sidecar.EvsUnsettledReasonNotAllowed:
		return "you may not write there any more"
	case sidecar.EvsUnsettledReasonRepositoryGone:
		return "the repository was deleted, or isn't shared with this device any more"
	case sidecar.EvsUnsettledReasonNoRoom:
		return "the storage had no room for it"
	case sidecar.EvsUnsettledReasonNotStorable:
		return "the storage can't hold a file with this name in this place"
	case sidecar.EvsUnsettledReasonFailed:
		return "it couldn't be sent, after several tries"
	case sidecar.EvsUnsettledReasonUncertain:
		return "it was sent, and whether it arrived can't be told any more"
	case sidecar.EvsUnsettledReasonContentLost:
		return "what was written couldn't be read on this device, after several tries"
	}
	if conflict.Code == "" {
		return "the storage didn't take it"
	}
	return "the storage didn't take it (" + urSearchSafe(conflict.Code) + ")"
}

// A conflict's time as the lines show it.
func urStorageConflictTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04 UTC")
}

// This device's version in words.
func urStorageConflictMine(conflict *sidecar.DaemonStorageConflict) string {
	by := "here"
	if conflict.AgentId != nil {
		by = "here by the agent " + conflict.AgentId.String()
	}
	if conflict.Removed {
		return fmt.Sprintf("deleted %s, %s", by, urStorageConflictTime(conflict.MadeMs))
	}
	if conflict.Kind == sidecar.EvsUnsettledKindMail || conflict.Kind == sidecar.EvsUnsettledKindDeposit {
		return fmt.Sprintf("written %s, %s, %s", by, urStorageConflictTime(conflict.MadeMs), urStorageSizeText(conflict.ByteCount))
	}
	return fmt.Sprintf("changed %s, %s, %s", by, urStorageConflictTime(conflict.MadeMs), urStorageSizeText(conflict.ByteCount))
}

// The store's version in words.
func urStorageConflictTheirs(conflict *sidecar.DaemonStorageConflict) string {
	theirs := conflict.Theirs
	if theirs == nil {
		if conflict.HolderOffline {
			return "can't be read now: the device that holds the storage is away"
		}
		return "can't be read now"
	}
	if theirs.Version == 0 {
		return "the file isn't there any more"
	}
	by := "a device this one doesn't know"
	switch {
	case theirs.Device != "":
		by = urSearchSafe(theirs.Device)
	case theirs.SignerSidecarId != nil:
		by = theirs.SignerSidecarId.String()
	}
	act := "changed"
	if theirs.Removed {
		act = "deleted"
	}
	return fmt.Sprintf("%s by %s, %s", act, by, urStorageConflictTime(theirs.TimeMs))
}

// What the person is asked for take, with what it gives up, "" where it gives up nothing; an error for a choice the two
// versions don't leave.
func urStorageConflictQuestion(conflict *sidecar.DaemonStorageConflict, take string) (string, error) {
	versions := urStorageConflictName(conflict) + "\n" + strings.Join(urStorageConflictVersions(conflict), "\n") + "\n"
	theirs := conflict.Theirs
	refused := conflict.Reason != sidecar.EvsUnsettledReasonChanged
	if refused != (take == sidecar.EvsConflictDelete || take == sidecar.EvsConflictAgain) {
		if refused {
			return "", errors.New("the storage refused this change, so it can't be taken: ur storage conflicts save keeps it as a file, ur storage conflicts again sends it once more, and ur storage conflicts delete deletes it")
		}
		return "", errors.New("this file has two versions: ur storage conflicts take chooses mine, theirs or both")
	}
	switch take {
	case sidecar.EvsConflictAgain:
		if !slices.Contains(conflict.Choices, take) {
			return "", errors.New("this one can't be sent again from here: ur storage conflicts save keeps it as a file")
		}
		if conflict.Reason == sidecar.EvsUnsettledReasonUncertain {
			return versions + "Send it again? It may arrive twice.", nil
		}
		return "", nil
	case sidecar.EvsConflictDelete:
		if conflict.Removed {
			return versions + "Forget that this device deleted the file?", nil
		}
		return versions + "Delete this device's version? It is only on this device and can't be brought back.", nil
	case sidecar.EvsConflictMine:
		if theirs == nil {
			return "", errors.New("the other version can't be read now, so nothing may be written over it: try again later, or save this device's version with ur storage conflicts save")
		}
		if theirs.Removed {
			return versions + "Put the file back as this device has it?", nil
		}
		act := "Write this device's version over theirs?"
		if conflict.Removed {
			act = "Delete the file, theirs with it?"
		}
		if theirs.Versionless {
			return versions + act + " This file keeps no old versions, so theirs can't be brought back.", nil
		}
		return versions + act + " Theirs stays among the file's old versions.", nil
	case sidecar.EvsConflictTheirs:
		if conflict.Removed {
			return versions + "Leave the file as it is there, and forget that this device deleted it?", nil
		}
		act := "Keep theirs and delete this device's version?"
		if theirs == nil {
			act = "Delete this device's version without seeing the other?"
		}
		return versions + act + " It is only on this device and can't be brought back.", nil
	}
	if conflict.Removed {
		return "", errors.New("this device deleted the file, so there is no version of its own to keep: choose mine or theirs")
	}
	return versions + "Keep both, this device's beside the other as a copy?", nil
}
