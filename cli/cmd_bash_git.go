package cli

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/scriptevs"
)

// What git only reads with, for a repo whose changes are saved as they are made.
var urScriptHistoryCommands = []string{"", "blame", "branch", "cat-file", "describe", "diff", "grep", "help", "log", "ls-files", "ls-tree", "reflog", "rev-list", "rev-parse", "shortlog", "show", "status", "tag"}

var errUrScriptSaved = errors.New("each change here is saved as it is made, so there is nothing to commit or push; git log shows them")

// Runs git in a folder of /evs. ran is false where the call isn't in one, and for a clone, which goes to /tmp.
func (self *urScript) runGit(ctx context.Context, call *bash.Call, words []string) (status int, ran bool) {
	folder, args := call.Dir, slices.Clone(words[1:])
	for 1 < len(args) && args[0] == "-C" {
		folder, args = call.Path(args[1]), args[2:]
	}
	inner, ok := strings.CutPrefix(folder+"/", "/evs/")
	if !ok || inner == "" || 0 < len(args) && (args[0] == "clone" || args[0] == "init") {
		return 0, false
	}
	first, below, _ := strings.Cut(strings.TrimSuffix(inner, "/"), "/")
	repo := self.evs.Named(ctx, first)
	if repo == nil || repo.Locked {
		return call.Fail("not a repository: /evs/%s", first), true
	}
	top := "/evs/" + first
	if below != "" {
		return call.Fail("run it in %s, the repository's top folder", top), true
	}
	if words[0] == "jj" && !repo.Git {
		return call.Fail("%s", errUrScriptSaved), true
	}
	command := ""
	if at := slices.IndexFunc(args, func(word string) bool { return !strings.HasPrefix(word, "-") }); 0 <= at {
		command = args[at]
	}
	if !repo.Git && !slices.Contains(urScriptHistoryCommands, command) {
		return call.Fail("%s", errUrScriptSaved), true
	}
	directory, err := self.copyOf(ctx, repo.RepoId)
	if err != nil {
		return call.Fail("%s", err), true
	}
	for i, word := range args {
		// a whole name in the folder is one from its top
		if rest, ok := strings.CutPrefix(word, top+"/"); ok {
			args[i] = rest
		}
	}
	reply := &sidecar.DaemonGitRunResult{}
	params := &sidecar.DaemonGitRunParams{Args: args, Jj: words[0] == "jj", Dir: directory, Network: self.network}
	if err := self.cli.awaitDaemon(ctx, sidecar.DaemonMethodGitRun, params, false, reply); err != nil {
		return call.Fail("%s", err), true
	}
	named := strings.NewReplacer(directory, top)
	named.WriteString(call.Stdout, reply.Stdout)
	named.WriteString(call.Stderr, reply.Stderr)
	return reply.ExitCode, true
}

// The folder on this computer where git runs for a repo, made on its first use.
func (self *urScript) copyOf(ctx context.Context, repoId sidecar.Id) (string, error) {
	reply := &sidecar.ScriptCopyReply{}
	if err := self.cli.awaitDaemon(ctx, sidecar.DaemonMethodScriptCopy, &sidecar.ScriptCopyParams{Network: self.network, RepoId: repoId}, false, reply); err != nil {
		return "", err
	}
	if reply.Refusal != nil {
		return "", scriptevs.ErrorOf(reply.Refusal)
	}
	var args []string
	directory := reply.Directory
	switch {
	case reply.Clone:
		repo := self.evs.Named(ctx, "id:"+repoId.String())
		if repo == nil {
			return "", errors.New("the repository is gone")
		}
		args, directory = []string{"clone", repo.Url, filepath.Base(reply.Directory)}, filepath.Dir(reply.Directory)
	case reply.Reset:
		args = []string{"reset", "--hard"}
	default:
		return reply.Directory, nil
	}
	ran := &sidecar.DaemonGitRunResult{}
	if err := self.cli.awaitDaemon(ctx, sidecar.DaemonMethodGitRun, &sidecar.DaemonGitRunParams{Args: args, Dir: directory, Network: self.network}, false, ran); err != nil {
		return "", err
	}
	if ran.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(ran.Stderr))
	}
	return reply.Directory, nil
}
