//go:build !ios_extension && !sidecar_http

// git pull (DESIGN-COMPUTE §13.4's fetch/pull row, §13.5's fetch, pull and push row; R-GIT-3; GIT-M13-06): fetch, then
// merge, as stock git's pull does with pull.rebase false:
//
//	branch    the remote branch named, else the current branch's upstream on origin; none refuses as git does, with
//	          its advice
//	fetch     GIT-M13-02's fetch of that one branch, tainting as the fetch taints, its lines as git's fetch prints them
//	merge     GIT-M13-06's merge of the fetched tip into HEAD: up to date, a fast-forward, or three-way, its theirs'
//	          markers naming the fetched commit by its full oid and its message `Merge branch '<b>' of <url>`, as
//	          git's pull names them; a conflict waits on the agent's commit as any merge's does
//
// The stale-tip flow (§13.4's push row): a push refused `(fetch first)`, then pull, then push again, which now
// descends from the remote's tip. A pull never pushes. A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// A pull with no remote branch named and no upstream to take.
var ErrGitPullNoUpstream = errors.New("git: There is no tracking information for the current branch")

// What a pull is asked.
type GitPullArgs struct {
	// The remote branch, its short name; "" for the current branch's upstream.
	Branch    string
	Committer *GitCommitter
}

// What a pull did.
type GitPullResult struct {
	// The remote branch it pulled.
	Branch string
	Fetch  *GitFetchResult
	Merge  *GitMergeResult
}

// Fetches the remote branch and merges it into HEAD: see the file header.
func (self *GitRepository) Pull(ctx context.Context, args *GitPullArgs) (*GitPullResult, error) {
	if args.Committer == nil || args.Committer.ClientId == (Id{}) {
		return nil, ErrGitCommitNoCommitter
	}
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	current, _ := strings.CutPrefix(head.Symbolic, GitBranchPrefix)
	branch := args.Branch
	if branch == "" {
		for _, upstream := range self.state.Branches {
			if upstream.Name == current {
				branch, _ = strings.CutPrefix(upstream.Merge, GitBranchPrefix)
			}
		}
	}
	if branch == "" {
		return nil, ErrGitPullNoUpstream
	}
	if err := GitCheckRefName(GitBranchPrefix + branch); err != nil {
		return nil, err
	}
	if gitMergeInProgress(self.fileSystem) {
		// refused before the fetch, as git refuses a pull while a merge waits
		index, err := self.worktree.ReadIndex()
		if err != nil {
			return nil, err
		}
		if index.Conflicted() {
			return nil, ErrGitMergeUnmerged
		}
		return nil, ErrGitMergeInProgress
	}
	result := &GitPullResult{Branch: branch}
	if result.Fetch, err = self.Fetch(ctx, []string{branch}); err != nil {
		return nil, err
	}
	tip, err := self.refs.Read(GitRemotePrefix + branch)
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, fmt.Errorf("%w: couldn't find remote ref %s", ErrGitRevUnknown, branch)
	}
	message := gitMergeInto(fmt.Sprintf("Merge branch '%s' of %s", branch, self.Remote()), current)
	if result.Merge, err = self.Merge(ctx, &GitMergeArgs{Rev: tip.String(), Name: tip.String(), Message: message, Committer: args.Committer}); err != nil {
		return result, err
	}
	return result, nil
}

// pull [origin] [<branch>]: fetch's lines on stderr, then merge's as git prints them.
func gitRunPull(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	names, err := gitRunPaths(rest, func(arg string) (bool, error) { return false, nil })
	if err != nil {
		return err
	}
	if 0 < len(names) && names[0] == GitRemoteName {
		names = names[1:]
	}
	if 1 < len(names) {
		out.fail(128, errors.New("ur git pulls one branch at a time"))
		return nil
	}
	branch := ""
	if len(names) == 1 {
		branch = strings.TrimPrefix(names[0], GitBranchPrefix)
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	result, err := repository.Pull(ctx, &GitPullArgs{Branch: branch, Committer: args.Committer})
	if errors.Is(err, ErrGitPullNoUpstream) {
		out.err("There is no tracking information for the current branch.",
			"Please specify which branch you want to merge with.",
			"",
			"    git pull origin <branch>",
			"",
			"If you wish to set tracking information for this branch you can do so with:",
			"",
			"    git push -u origin <branch>")
		out.exitCode = 1
		return nil
	}
	if result != nil && result.Fetch != nil {
		lines := []string{}
		for _, ref := range result.Fetch.Refs {
			switch {
			case ref.Missing || gitOidEqual(ref.OldTip, ref.Tip):
			case ref.OldTip == nil:
				lines = append(lines, fmt.Sprintf(" * [new branch]      %s -> origin/%s", ref.Branch, ref.Branch))
			case ref.Tip != nil:
				lines = append(lines, fmt.Sprintf("   %s..%s  %s -> origin/%s", gitShortHex(*ref.OldTip), gitShortHex(*ref.Tip), ref.Branch, ref.Branch))
			}
		}
		if 0 < len(lines) {
			out.err(append([]string{"From " + repository.Remote()}, lines...)...)
		}
	}
	var merged *GitMergeResult
	if result != nil {
		merged = result.Merge
	}
	return gitRunMergeAnswer(repository, settings, merged, err, out)
}
