//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// git in a repository of files (DESIGN-COMPUTE §61.2), whose saves are its commits. There is nothing left to add, to commit
// or to push, and such a command ends as a success that says so: a change that is saved is where a push would have brought
// it, and the rest of `git commit && git push && ...` still runs. log, show, diff and grep read the saves as commits, from an
// export (§11.12) that is made for the one command and gone as it ends. Each save is judged as evs_read judges it, so one that
// came from outside taints the run before any of its files is here. Any other command is refused.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What git prints of a worktree without changes for a command, and what our line says there is nothing left to do.
var gitFilesAnswers = map[string][2]string{
	"init":   {"", "commit"},
	"status": {"On branch main\nnothing to commit, working tree clean\n", "commit"},
	"add":    {"", "add"},
	"commit": {"", "commit"},
	"push":   {"Everything up-to-date\n", "push"},
	"pull":   {"Already up to date.\n", "pull"},
	"fetch":  {"", "fetch"},
}

// What reads the saves of such a repository as commits.
var gitFilesReads = []string{"log", "show", "diff", "grep"}

// The flags of a status that prints nothing of a worktree without changes.
var gitShortStatusFlags = []string{"-s", "--short", "--porcelain", "--porcelain=v1", "--porcelain=v2", "-z"}

// Answers git for a repository of files, whose every change is already saved: its history for a command that reads, what git
// says where nothing is left to do, or why git can't do more there.
func (self *GitTool) filesAnswer(ctx context.Context, call *HarnessCall, repoId Id, prefix string, parsed *GitParsedArgs) (*HarnessToolResult, error) {
	network := self.harness.network
	places := harnessPlacesOf(ctx, network, self.harness.clock.Now())
	folder := places.Path(repoId, "")
	repo, err := harnessEvsRepoOf(network, repoId)
	if err != nil {
		return nil, err
	}
	listing, err := repo.List(ctx, &EvsReadArgs{})
	if err != nil {
		return nil, harnessDesignCheckedError(network, err)
	}
	said, isAnswered := gitFilesAnswers[parsed.Command]
	reads := !parsed.jj && slices.Contains(gitFilesReads, parsed.Command)
	if reads && call.Workspace().HostPath() != "" && slices.Contains(scriptGitKinds, network.RepoKind(repoId)) {
		result, err := self.filesHistory(ctx, call, repoId, folder, prefix, parsed)
		if !errors.Is(err, errEvsExportTooLarge) {
			return result, err
		}
	}
	if parsed.jj || !isAnswered {
		text := "nothing was changed: " + harnessShownName(folder) + " saves each file as it is written, and git only reads there, with log, show, diff, grep and status"
		if reads {
			text = "nothing was read: the versions of " + harnessShownName(folder) + " are too many for git to read here"
		}
		if at := slices.IndexFunc(listing.Entries, func(entry *EvsListEntry) bool { return entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE }); 0 <= at {
			file := places.Path(repoId, string(listing.Entries[at].Name))
			if harnessCallHasTool(call, self.harness, HarnessToolUrBash) {
				text += ". A file's versions: ur evs history " + harnessNoteWord(file)
			} else if harnessCallHasTool(call, self.harness, HarnessToolEvsHistory) {
				text += ". A file's versions: evs_history with the path " + harnessShownName(file)
			}
		}
		return nil, refusalSaying(errGitToolFiles, text)
	}
	stdout, stderr := said[0], ""
	switch parsed.Command {
	case "status":
		if slices.ContainsFunc(parsed.Args, func(arg string) bool { return slices.Contains(gitShortStatusFlags, arg) }) {
			stdout = ""
		}
	case "push":
		stdout, stderr = "", said[0]
	}
	held := "it has no file yet"
	if listing.HeadVersion != 0 {
		held = fmt.Sprintf("version %d of it holds every change", listing.HeadVersion)
	}
	details, err := json.Marshal(&GitToolDetails{Command: parsed.Command})
	if err != nil {
		return nil, err
	}
	return gitToolAnswer(ctx, 0, stdout, stderr, fmt.Sprintf("[sidecar] %s saves each file as it is written, so nothing is left to %s: %s\n", harnessShownName(folder), said[1], held), "", details, HarnessToolTrusted), nil
}

// Runs one command that reads on the saves of a repository of files.
func (self *GitTool) filesHistory(ctx context.Context, call *HarnessCall, repoId Id, folder string, prefix string, parsed *GitParsedArgs) (result *HarnessToolResult, err error) {
	remote, err := ParseGitRemoteUrl(EvsRepoIdUrl(self.harness.network.Identity(), repoId))
	if err != nil {
		return nil, err
	}
	copies := filepath.Join(call.Workspace().HostPath(), harnessCopiesFolder)
	if err := os.MkdirAll(copies, 0o700); err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp(copies, "history-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(directory)) }()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(directory, nil)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, closeFileSystem()) }()
	run, runId := call.Run(), call.Run().Id()
	evs, err := self.connection(call, fileSystem)(ctx, remote)
	if err != nil {
		return nil, err
	}
	// nothing of it outlives the command, so the run alone has the mark
	evs.Taint = func(ctx context.Context) error { return run.Taint(ctx, RunTaintUntrustedData) }
	gate := newGitFetchGate(evs, repoId)
	if _, err := evs.Evs.Repo(repoId).Export(WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId}), &EvsExportArgs{
		Dir: filepath.Join(directory, scriptGitName), RefNames: [][]byte{[]byte(harnessEvsMainRef)}, maxByteCount: self.settings.FilesHistoryByteCount,
		provenance: func(ctx context.Context, refId Id, statement *EvsVerifiedStatement, metadata *protocol.EvsSealedMetadata) error {
			return gate.see(ctx, refId, statement.Statement, metadata)
		},
	}); err != nil {
		if errors.Is(err, errEvsExportTooLarge) {
			return nil, err
		}
		return nil, harnessEvsError(err)
	}
	if reset := GitRun(ctx, &GitRunArgs{FileSystem: fileSystem, Dir: folder, Settings: self.settings, Args: []string{"reset", "--hard"}}); reset.ExitCode != 0 {
		return nil, fmt.Errorf("%s couldn't be read as commits: %s", folder, reset.Stderr)
	}
	if prefix != "" {
		if info, err := fileSystem.Lstat(prefix); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("fatal: cannot change to %s: No such file or directory", gitQuotedName(path.Join(folder, prefix)))
		}
	}
	ran := GitRun(ctx, &GitRunArgs{FileSystem: fileSystem, Dir: folder, Prefix: prefix, Root: folder, Settings: self.settings, Args: parsed.Args})
	stdout, stderr, cut := gitCapOutput(ran.Stdout, ran.Stderr+parsed.Note(), self.settings.OutputByteCount, run.checkedText)
	details, err := json.Marshal(gitToolDetailsOf(parsed.Command, ran, cut))
	if err != nil {
		return nil, err
	}
	return gitToolAnswer(ctx, ran.ExitCode, stdout, stderr, "", "", details, HarnessToolTrusted), nil
}
