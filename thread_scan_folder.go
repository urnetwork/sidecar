//go:build !ios_extension && !sidecar_http

// What a folder takes with it that stands nowhere else, for one that is about to go (DESIGN-COMPUTE §7.5; owner decisions
// 1169, 1177). Unlike the scan's findings (thread_scan.go), which are what a person has left to do, it is every commit:
// wherever in the folder its repository is, and whatever names it there.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// The repositories in a folder.
type threadFolderRepositories struct {
	// Each folder over a repository, by its .git or .jj.
	worktrees []string
	// Each git directory with no folder over it that says so: a bare repository, and what a repository keeps of each of
	// its submodules, which stays after the submodule's own folder went.
	gitDirectories []string
}

// Finds every repository in folder, hidden or inside another one. A folder that can't be read is an error. Links are
// never followed.
func threadFindFolderRepositories(ctx context.Context, folder string) (*threadFolderRepositories, error) {
	found := &threadFolderRepositories{}
	var walk func(directory string) error
	walk = func(directory string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(directory)
		if errors.Is(err, fs.ErrNotExist) {
			// gone meanwhile, or never there
			return nil
		}
		if err != nil {
			return err
		}
		held := func(name string, isDir bool) bool {
			return slices.ContainsFunc(entries, func(entry os.DirEntry) bool { return entry.Name() == name && entry.IsDir() == isDir })
		}
		bare := held("HEAD", false) && held("objects", true) && held("refs", true)
		if bare {
			found.gitDirectories = append(found.gitDirectories, directory)
		}
		if slices.ContainsFunc(entries, func(entry os.DirEntry) bool { return entry.Name() == ".git" || entry.Name() == threadJjName }) {
			found.worktrees = append(found.worktrees, directory)
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() || name == threadJjName || bare && (name == "objects" || name == "refs") {
				continue
			}
			child := filepath.Join(directory, name)
			if name == ".git" {
				child = filepath.Join(child, "modules")
			}
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(filepath.Clean(folder)); err != nil {
		return nil, err
	}
	return found, nil
}

// How many commits the git directory at path takes with it: those its branches, tags, stash and HEAD name that no remote
// has. since is ThreadScanArgs.AloneSince.
func threadGitDirectoryAlone(ctx context.Context, path string, since int64, settings *ThreadSettings) (int, error) {
	settings = threadSettingsOr(settings)
	fileSystem, err := openThreadGitFileSystemOver(path, path, settings.Scan)
	if err != nil {
		return 0, err
	}
	defer fileSystem.Close()
	scan := newThreadScan(ctx, settings, fileSystem)
	if err := scan.checkConfig(); err != nil {
		return 0, err
	}
	own := []EvsGitOid{}
	head, err := scan.refs.Head()
	if err != nil {
		return 0, err
	}
	if head.Oid != nil {
		own = append(own, *head.Oid)
	}
	if stash, err := scan.refs.Read(gitStashRef); err != nil {
		return 0, err
	} else if stash != nil {
		own = append(own, *stash)
	}
	refs := map[string][]EvsGitOid{}
	for _, prefix := range []string{GitBranchPrefix, "refs/remotes/", GitTagPrefix} {
		listed, err := scan.refs.List(prefix)
		if err != nil {
			return 0, err
		}
		refs[prefix] = threadRefOids(listed)
	}
	tags, err := scan.peelAll(refs[GitTagPrefix])
	if err != nil {
		return 0, err
	}
	remotes := refs["refs/remotes/"]
	return scan.alone(append(own, refs[GitBranchPrefix]...), tags, remotes, 0 < len(remotes), since)
}

// How many commits own and tags name that no remote has, as far as was read here. A remote's tags stand beside a
// clone's own and nothing tells them apart, so of a repository with a remote those count whose commit was made since the
// folder was: a tag the remote had is older. The bundled git fetches none, so all of its are the clone's own.
func (self *threadScan) alone(own []EvsGitOid, tags []EvsGitOid, remotes []EvsGitOid, hasRemote bool, since int64) (int, error) {
	own = slices.Clone(own)
	_, err := self.fileSystem.Lstat(gitStateName)
	every := err == nil || !hasRemote
	for _, tag := range tags {
		commit, err := self.commit(tag)
		if err != nil {
			return 0, err
		}
		if every || commit.time == 0 || since <= commit.time {
			own = append(own, tag)
		}
	}
	if len(own) == 0 {
		return 0, nil
	}
	outside, _, err := self.revList(own, remotes)
	return len(outside), err
}
