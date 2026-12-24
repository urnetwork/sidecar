// ur threads unsaved (DESIGN-COMPUTE §7.5, §36.11; DESIGN-UI.md T85; owner decisions 1168, 1169, 1177, 1273): the folders
// of sessions on this computer whose work isn't saved, over the daemon's kept methods (the root's harness_kept.go).
//
//	ur threads unsaved                            each folder, what of it isn't saved, and what becomes of that
//	ur threads unsaved push <id> [--repo=<dir>]   shows the push of a repository's commits to its git host, and sends it
//	                                              after the person's yes
//	ur threads unsaved delete <id>                deletes a folder with everything in it, after the person's yes
//
// The yes is read from /dev/tty, and the daemon refuses all of these to a process under an agent. The push sends what was
// shown and nothing else, by its digest. Names, remotes and commits are other people's or an agent's text. The sentences
// are the apps' own (localizations' kept_ keys).

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

var errUrKeptUnread = errors.New("couldn't check for unsaved work: the folders of your agents' sessions on this computer can't be read")

// One kept call. A refusal is an error of its own sentence.
func callUrKept(ctx context.Context, cli *urCli, method string, params *sidecar.DaemonKeptParams, confirmed bool) (*sidecar.DaemonKeptReply, error) {
	timeout := cli.settings.CallTimeout
	if method == sidecar.DaemonMethodKeptPush || method == sidecar.DaemonMethodKeptSend {
		// these ask the git host
		timeout += sidecar.DefaultHarnessKeptSettings().ActTimeout
	}
	reply := &sidecar.DaemonKeptReply{}
	if err := cli.callDaemonWithin(ctx, timeout, method, params, confirmed, reply); err != nil {
		if rpcErr := (*sidecar.DaemonRpcError)(nil); errors.As(err, &rpcErr) && rpcErr.Message == sidecar.ErrHarnessKeptUnread.Error() {
			err = errUrKeptUnread
		}
		return nil, err
	}
	if reply.Refusal == nil {
		return reply, nil
	}
	text := sidecar.HarnessSanitizeLine(reply.Refusal.Message)
	if reply.Refusal.Code == sidecar.HarnessKeptCodeNotListed {
		text = "This repository isn't on your list. ur git-host allow <address> adds it."
	}
	return nil, errors.New(text)
}

func urKeptFolders(ctx context.Context, cli *urCli, network string) (*sidecar.HarnessKept, error) {
	params := &sidecar.DaemonKeptParams{Network: network}
	reply, err := callUrKept(ctx, cli, sidecar.DaemonMethodKeptList, params, false)
	if errors.Is(err, errUrKeptUnread) {
		select {
		case <-ctx.Done():
		case <-time.After(cli.settings.KeptCountRetryWait):
			reply, err = callUrKept(ctx, cli, sidecar.DaemonMethodKeptList, params, false)
		}
	}
	if err != nil {
		return nil, err
	}
	if reply.Kept == nil {
		return nil, errors.New("the daemon answered no folders")
	}
	return reply.Kept, nil
}

// How many folders of a network's sessions this computer keeps. The zero value isn't none: somebody may wipe the computer
// on ur's word, so only a count that was read says that nothing is left (owner decision 1273).
type urKeptCount struct {
	read  bool
	count int
	// It isn't an agent's to read, so nothing is said of it.
	refused bool
}

// Each network's count, in order. One that can't be told is asked for once more, since a daemon that just started has yet
// to look into its folders.
func urKeptCounts(ctx context.Context, cli *urCli, networks []string) []urKeptCount {
	counts := make([]urKeptCount, len(networks))
	for try := range 2 {
		unread := false
		for i, network := range networks {
			if counts[i].read || counts[i].refused {
				continue
			}
			reply, err := callUrKept(ctx, cli, sidecar.DaemonMethodKeptCount, &sidecar.DaemonKeptParams{Network: network}, false)
			switch {
			case err == nil:
				counts[i] = urKeptCount{read: true, count: reply.Count}
			case isUrPersonOnly(err):
				counts[i].refused = true
			default:
				unread = true
			}
		}
		if !unread || try != 0 {
			break
		}
		select {
		case <-ctx.Done():
			return counts
		case <-time.After(cli.settings.KeptCountRetryWait):
		}
	}
	return counts
}

// Whether err is the daemon's refusal of a method that is the person's alone.
func isUrPersonOnly(err error) bool {
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	return errors.As(err, &rpcErr) && (rpcErr.Message == sidecar.ErrDaemonMethodPersonOnly.Error() || rpcErr.Message == sidecar.ErrHarnessPersonOnly.Error())
}

// Whether it is known that nothing is kept.
func (self urKeptCount) none() bool {
	return self.read && self.count == 0
}

// In a few words, "" for none.
func (self urKeptCount) label() string {
	switch {
	case self.none() || self.refused:
		return ""
	case !self.read:
		return "Couldn't check for unsaved work"
	}
	return "Unsaved work"
}

// In a sentence with what to run, "" for none.
func (self urKeptCount) line() string {
	switch label := self.label(); {
	case label == "":
		return ""
	case !self.read:
		return label + ". ur threads unsaved tries again"
	default:
		return fmt.Sprintf("%s (%d), on this computer only. ur threads unsaved lists it", label, self.count)
	}
}

func urKeptName(folder *sidecar.HarnessKeptFolder) string {
	if name := sidecar.HarnessSanitizeLine(folder.Name); strings.TrimSpace(name) != "" {
		return name
	}
	return "Session without a name"
}

func urKeptQuantity(count int, one string, more string) string {
	if count == 1 {
		return one
	}
	return fmt.Sprintf(more, count)
}

// One repository's line: its place, what it is a clone of, and what isn't saved.
func urKeptRepositoryLine(repository *sidecar.HarnessKeptRepository) string {
	remote := "made in this session"
	if repository.Remote != "" {
		remote = sidecar.HarnessSanitizeLine(repository.Remote)
	}
	unsaved := []string{}
	if 0 < repository.CommitCount {
		unsaved = append(unsaved, urKeptQuantity(repository.CommitCount, "1 commit", "%d commits"))
	}
	if 0 < repository.FileCount {
		unsaved = append(unsaved, urKeptQuantity(repository.FileCount, "1 changed file", "%d changed files"))
	}
	return fmt.Sprintf("%s  %s: %s", sidecar.HarnessSanitizeLine(repository.Directory), remote, strings.Join(unsaved, ", "))
}

func printUrKept(out io.Writer, kept *sidecar.HarnessKept) {
	if len(kept.Folders) == 0 {
		fmt.Fprintln(out, "Everything is saved.")
		return
	}
	fmt.Fprintln(out, "This work is on this computer only. It stays here until it's saved, or until you delete it.")
	if kept.DiskLow {
		fmt.Fprintln(out, "This computer has little room left. Delete a folder you no longer need.")
	}
	for _, folder := range kept.Folders {
		id := sidecar.HarnessSanitizeLine(folder.Id)
		fmt.Fprintf(out, "\n%s  %s, left %s\n", id, urKeptName(folder), time.UnixMilli(folder.KeptMs).Format("2006-01-02 15:04"))
		fmt.Fprintf(out, "  %s\n", sidecar.HarnessSanitizeLine(folder.Path))
		if folder.Former {
			fmt.Fprintln(out, "  From a network this computer has left")
		}
		if folder.Unread {
			fmt.Fprintln(out, "  Part of this can't be read, so there may be more.")
		}
		if folder.Busy {
			fmt.Fprintln(out, "  In use now")
		}
		for _, repository := range folder.Repositories {
			fmt.Fprintf(out, "  %s\n", urKeptRepositoryLine(repository))
			switch repository.Way {
			case sidecar.HarnessKeptSaves:
				fmt.Fprintln(out, "    Saves by itself soon")
			case sidecar.HarnessKeptPushes:
				fmt.Fprintf(out, "    Ready to push: ur threads unsaved push %s --repo=%s\n", id, urDoctorQuote(sidecar.HarnessSanitizeLine(repository.Directory)))
			default:
				fmt.Fprintln(out, "    Only in this folder")
			}
		}
	}
	fmt.Fprintln(out, "\nTo delete a folder for good: ur threads unsaved delete <id>")
}

func runUrThreadsUnsaved(ctx context.Context, cli *urCli, network string, push bool, remove bool, id string, directory string) error {
	kept, err := urKeptFolders(ctx, cli, network)
	if err != nil {
		return err
	}
	if !push && !remove {
		printUrKept(cli.stdout, kept)
		return nil
	}
	for _, folder := range kept.Folders {
		switch {
		case folder.Id != id:
		case push:
			return pushUrKept(ctx, cli, network, folder, directory)
		default:
			return deleteUrKept(ctx, cli, network, folder)
		}
	}
	return errors.New("no unsaved work is kept under that id. ur threads unsaved lists it")
}

// Names every repository with what goes, then asks.
func deleteUrKept(ctx context.Context, cli *urCli, network string, folder *sidecar.HarnessKeptFolder) error {
	question := &strings.Builder{}
	fmt.Fprintf(question, "%s\n%s\nEverything in it is deleted and can't be brought back. This is saved nowhere else:\n", urKeptName(folder), sidecar.HarnessSanitizeLine(folder.Path))
	for _, repository := range folder.Repositories {
		fmt.Fprintf(question, "  %s\n", urKeptRepositoryLine(repository))
	}
	if folder.Unread {
		fmt.Fprintln(question, "  Part of this can't be read, so there may be more.")
	}
	question.WriteString("Delete this folder?")
	confirmed, err := confirmOnTty(cli, question.String())
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if _, err := callUrKept(ctx, cli, sidecar.DaemonMethodKeptDelete, &sidecar.DaemonKeptParams{Network: network, Id: folder.Id}, true); err != nil {
		return err
	}
	cli.printf("Deleted %s\n", urKeptName(folder))
	return nil
}

// The repository a push means: the one named, else the only one that can be pushed.
func urKeptPushed(folder *sidecar.HarnessKeptFolder, directory string) (*sidecar.HarnessKeptRepository, error) {
	var found *sidecar.HarnessKeptRepository
	for _, repository := range folder.Repositories {
		switch {
		case directory != "" && repository.Directory != directory && sidecar.HarnessSanitizeLine(repository.Directory) != directory:
		case directory == "" && repository.Way != sidecar.HarnessKeptPushes:
		case found != nil:
			return nil, errors.New("this folder has several repositories to push. Name one with --repo=<dir>")
		default:
			found = repository
		}
	}
	switch {
	case found == nil && directory != "":
		return nil, errors.New("this folder has no such repository with unsaved work. ur threads unsaved lists them")
	case found == nil:
		return nil, errors.New("nothing in this folder can be pushed")
	}
	return found, nil
}

// Shows what the push would do on the terminal, asks there, and sends just that.
func pushUrKept(ctx context.Context, cli *urCli, network string, folder *sidecar.HarnessKeptFolder, directory string) error {
	repository, err := urKeptPushed(folder, directory)
	if err != nil {
		return err
	}
	name := sidecar.HarnessSanitizeLine(repository.Remote)
	params := &sidecar.DaemonKeptParams{Network: network, Id: folder.Id, Directory: repository.Directory}
	reply, err := callUrKept(ctx, cli, sidecar.DaemonMethodKeptPush, params, false)
	if err != nil {
		return err
	}
	push := reply.Push
	switch {
	case push == nil:
		return errors.New("the daemon answered no push")
	case push.Page == nil:
		cli.printf("The host already has every commit of %s.\n", name)
		sayUrKeptGone(cli, push)
		return nil
	case len(push.Page.Reasons) != 0:
		reasons := []string{}
		for _, reason := range push.Page.Reasons {
			reasons = append(reasons, sidecar.HarnessSanitizeLine(reason.Text))
		}
		return fmt.Errorf("this push can't be shown whole, so ur doesn't send it: %s", strings.Join(reasons, ". "))
	}
	confirmed, err := confirmOnTty(cli, urKeptPushText(push.Page)+"Push?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was pushed\n")
		return nil
	}
	params.Digest = push.Digest
	if reply, err = callUrKept(ctx, cli, sidecar.DaemonMethodKeptSend, params, true); err != nil {
		return err
	}
	cli.printf("Pushed %s\n", name)
	if reply.Push != nil {
		sayUrKeptGone(cli, reply.Push)
	}
	return nil
}

func sayUrKeptGone(cli *urCli, push *sidecar.HarnessKeptPush) {
	if push.Removed {
		cli.printf("The folder is gone too, as everything in it is saved.\n")
	}
}

// The names of a push's lines. One without a name here stands under its field's.
var urKeptPushNames = map[string]string{
	sidecar.ApprovalLineRepository:             "Repository",
	sidecar.ApprovalLineBranch:                 "Branch",
	sidecar.ApprovalLineTag:                    "Tag",
	sidecar.ApprovalLinePlainLetters:           "In plain letters",
	sidecar.ApprovalLineRefChange:              "What happens",
	sidecar.ApprovalLineCommitNow:              "Commit now",
	sidecar.ApprovalLineCommitAfter:            "Commit after",
	sidecar.ApprovalLineReplacedCommits:        "Commits it replaces",
	sidecar.ApprovalLineReplacedCommitsAtLeast: "Commits it replaces, at least",
	sidecar.ApprovalLineNewCommits:             "New commits",
	sidecar.ApprovalLineCommits:                "Their titles",
	sidecar.ApprovalLineOlderCommits:           "Older ones, not listed",
	sidecar.ApprovalLineHostRuns:               "Files the host runs",
	sidecar.ApprovalLineHostRunsMore:           "More files the host runs",
	sidecar.ApprovalLineAlsoRead:               "The session has also read",
}

// The page of a push as the terminal shows it, nothing left out: what it does, what to notice, then every line.
func urKeptPushText(page *sidecar.ApprovalPage) string {
	text := &strings.Builder{}
	for _, note := range page.Meanings {
		fmt.Fprintf(text, "%s\n", sidecar.HarnessSanitizeLine(note.Text))
	}
	for _, note := range page.Warnings {
		fmt.Fprintf(text, "! %s\n", sidecar.HarnessSanitizeLine(note.Text))
	}
	for _, line := range page.Lines {
		name := urKeptPushNames[line.Id]
		if name == "" {
			name = sidecar.HarnessSanitizeLine(line.Name)
		}
		if line.Outside {
			name += " (not ur's words)"
		}
		values := strings.Split(line.Text(), "\n")
		if len(values) == 1 {
			fmt.Fprintf(text, "  %s: %s\n", name, sidecar.HarnessSanitizeLine(values[0]))
			continue
		}
		fmt.Fprintf(text, "  %s:\n", name)
		for _, value := range values {
			fmt.Fprintf(text, "    %s\n", sidecar.HarnessSanitizeLine(value))
		}
	}
	return text.String()
}
