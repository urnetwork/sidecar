// ur storage conflicts: the files changed on this device while the storage's device was away that changed there too
// (storage_conflicts.go; DESIGN.md §11.11's queue row). Both versions stand until the person chooses:
//
//	ur storage conflicts                 each such file with its two versions, and the id the others take
//	ur storage conflicts save <id> <dir> both versions as files in a folder, so that a person can compare them. Nothing changes
//	ur storage conflicts take <id> mine|theirs|both
//	                                     the choice, asked y/N on the terminal with what it gives up: mine writes this
//	                                     device's version over the other, theirs deletes this device's, both writes this
//	                                     device's beside the other as a copy
//
// All three are the person's alone: an agent's shell is refused each by its row (daemon_method_rules.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Runs the part of ur storage conflicts its words name.
func runUrStorageConflicts(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	if !urOptionBool(options, "save") && !urOptionBool(options, "take") {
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
		if len(reply.Files) < 2 {
			cli.printf("one of the two versions removed the file or can't be read now, so it has no file: ur storage conflicts says which\n")
		}
		return nil
	}
	for _, take := range []string{sidecar.EvsConflictMine, sidecar.EvsConflictTheirs, sidecar.EvsConflictBoth} {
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
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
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
		case take == sidecar.EvsConflictTheirs:
			cli.printf("this device's version is deleted\n")
		case reply.Queued:
			cli.printf("%s waits to be sent to the storage\n", urSearchSafe(reply.Path))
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

// Each file with its two versions, then how to go on.
func urStorageConflictLines(conflicts []*sidecar.DaemonStorageConflict) []string {
	if len(conflicts) == 0 {
		return []string{"no file waits for a choice"}
	}
	lines := []string{}
	for _, conflict := range conflicts {
		where := "repository " + conflict.RepoId.String()
		if conflict.Ref != "" {
			where += ", " + urSearchSafe(conflict.Ref)
		}
		lines = append(lines, fmt.Sprintf("%s  %s  (%s)", conflict.QueueId, urSearchSafe(conflict.Path), where),
			"  mine:    "+urStorageConflictMine(conflict), "  theirs:  "+urStorageConflictTheirs(conflict))
	}
	return append(lines,
		"ur storage conflicts save <id> <dir> saves both versions as files; ur storage conflicts take <id> mine, theirs or both chooses")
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

// What the person is asked for take, with what it gives up; an error for a choice the two versions don't leave.
func urStorageConflictQuestion(conflict *sidecar.DaemonStorageConflict, take string) (string, error) {
	path := urSearchSafe(conflict.Path)
	versions := fmt.Sprintf("%s\n  mine:    %s\n  theirs:  %s\n", path, urStorageConflictMine(conflict), urStorageConflictTheirs(conflict))
	theirs := conflict.Theirs
	switch take {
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
