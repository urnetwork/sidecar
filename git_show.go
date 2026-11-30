//go:build !ios_extension && !sidecar_http

// git show (DESIGN-COMPUTE §13.5's show row; R-GIT-3; GIT-M13-05): a commit, or what <rev>:<path> names, as stock git
// shows it:
//
//	commit     the medium header log prints, a blank line, then its patch against its first parent (against nothing
//	           for a root commit), renames found as diff finds them; a merge's header alone, since git's combined
//	           diff is not built here (incomplete)
//	rev:path   a blob's bytes as they are, a link's target among them; a tree's `tree <rev>:<path>`, a blank line and
//	           its names, a directory's with a trailing slash; <rev>: the commit's own tree
//
// A blob not fetched yet is fetched through the promisor, the run tainted first as GIT-M13-02 says. A GitRepository is
// one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"strings"
)

// What show answers: the lines, or for a blob its bytes as they are; and a commit's diff for the details.
type GitShowResult struct {
	Lines []string
	Blob  []byte
	Diff  *GitDiff
}

// Shows what object names: see the file header.
func (self *GitRepository) Show(ctx context.Context, object string) (*GitShowResult, error) {
	if object == "" {
		object = GitHeadRef
	}
	if rev, path, found := strings.Cut(object, ":"); found {
		return self.showPath(ctx, object, rev, path)
	}
	commit, err := self.ResolveRev(ctx, object)
	if err != nil {
		return nil, err
	}
	entries, err := self.Log(ctx, &GitLogArgs{Rev: commit.String(), MaxCount: 1})
	if err != nil {
		return nil, err
	}
	lines, err := self.LogLines(entries, &GitLogArgs{})
	if err != nil {
		return nil, err
	}
	result := &GitShowResult{Lines: lines}
	entry := entries[0]
	if 1 < len(entry.Parents) {
		return result, nil
	}
	var from *EvsGitOid
	if len(entry.Parents) == 1 {
		if from, err = self.treeOfCommit(ctx, entry.Parents[0]); err != nil {
			return nil, err
		}
	}
	tree := entry.Commit.TreeOid
	if result.Diff, err = self.DiffTrees(ctx, from, &tree, nil, -1, self.settings.RenameDiffLimit); err != nil {
		return nil, err
	}
	if 0 < len(result.Diff.Files) {
		result.Lines = append(append(result.Lines, ""), result.Diff.Patch()...)
	}
	return result, nil
}

// <rev>:<path>: a blob's bytes, or a tree's listing.
func (self *GitRepository) showPath(ctx context.Context, object string, rev string, path string) (*GitShowResult, error) {
	if rev == "" {
		rev = GitHeadRef
	}
	commit, err := self.ResolveRev(ctx, rev)
	if err != nil {
		return nil, err
	}
	tree, err := self.treeOfCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	at, mode := *tree, EvsGitModeDirectory
	path = strings.Trim(path, "/")
	if path != "" {
		for _, name := range strings.Split(path, "/") {
			if mode != EvsGitModeDirectory {
				return nil, fmt.Errorf("%w: path '%s' does not exist in '%s'", ErrGitRevUnknown, path, rev)
			}
			entries, err := self.objects.ReadTree(ctx, at)
			if err != nil {
				return nil, err
			}
			found := false
			for _, entry := range entries {
				if string(entry.Name) == name {
					at, mode, found = entry.Oid, entry.CanonMode, true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("%w: path '%s' does not exist in '%s'", ErrGitRevUnknown, path, rev)
			}
		}
	}
	if mode == EvsGitModeDirectory {
		entries, err := self.objects.ReadTree(ctx, at)
		if err != nil {
			return nil, err
		}
		lines := []string{"tree " + object, ""}
		for _, entry := range entries {
			name := gitQuotePath(string(entry.Name))
			if entry.CanonMode == EvsGitModeDirectory {
				name += "/"
			}
			lines = append(lines, name)
		}
		return &GitShowResult{Lines: lines}, nil
	}
	if mode == EvsGitModeGitlink {
		return nil, fmt.Errorf("%w: '%s' is a submodule's commit, which ur git does not hold", ErrGitRevUnknown, object)
	}
	blob, err := self.diffBlob(ctx, at)
	if err != nil {
		return nil, err
	}
	return &GitShowResult{Blob: blob}, nil
}
