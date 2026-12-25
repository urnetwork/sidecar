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
	"strings"
	"time"
)

// The repositories in a folder.
type threadFolderRepositories struct {
	// Each folder over a repository, by its .git or .jj.
	worktrees []string
	// Each git directory with no folder over it that says so: a bare repository, and what a repository keeps of each of
	// its submodules, which stays after the submodule's own folder went.
	gitDirectories []string
}

// Finds every repository in folder, hidden or inside another one. A folder that can't be read is an error, beside what
// was found before it. Links are never followed.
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
	err := walk(filepath.Clean(folder))
	return found, err
}

// How many commits the git directory at path takes with it: those its HEAD and its refs name that no remote has. since is
// ThreadScanArgs.AloneSince.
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
	refs := map[string][]GitRef{}
	for _, prefix := range []string{GitBranchPrefix, "refs/remotes/", GitTagPrefix} {
		if refs[prefix], err = scan.refs.List(prefix); err != nil {
			return 0, err
		}
	}
	remotes := threadRefOids(refs["refs/remotes/"])
	return scan.alone(append(own, threadRefOids(refs[GitBranchPrefix])...), refs[GitTagPrefix], remotes, 0 < len(remotes), since)
}

// How many commits own, tags and the repository's other refs (otherRefs) name that no remote has, as far as was read here.
// A remote's tags stand beside a clone's own and nothing says which is which, so of a repository with a remote those count
// that stand in a file of their own, as git writes each new one while a clone packs the remote's, all of them once git
// packed the refs again (packedSinceClone), and those whose commit was made since the folder was. A remote's tag counts
// too then, or where a later fetch brought it, unless a branch of the remote reaches it: the folder stays for the person
// to delete. The bundled git fetches none, so all of its are the clone's own.
func (self *threadScan) alone(own []EvsGitOid, tags []GitRef, remotes []EvsGitOid, hasRemote bool, since int64) (int, error) {
	others, err := self.otherRefs()
	if err != nil {
		return 0, err
	}
	own = slices.Concat(own, others)
	_, err = self.fileSystem.Lstat(gitStateName)
	every := err == nil || !hasRemote
	if !every && 0 < len(tags) {
		if every, err = self.packedSinceClone(); err != nil {
			return 0, err
		}
	}
	for _, tag := range tags {
		tips, err := self.peelAll([]EvsGitOid{tag.Oid})
		if err != nil {
			return 0, err
		}
		_, err = self.fileSystem.Lstat(".git/" + tag.Name)
		loose := err == nil
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
		for _, tip := range tips {
			commit, err := self.commit(tip)
			if err != nil {
				return 0, err
			}
			if every || loose || commit.time == 0 || since <= commit.time {
				own = append(own, tip)
			}
		}
	}
	if len(own) == 0 {
		return 0, nil
	}
	outside, _, err := self.revList(own, remotes)
	return len(outside), err
}

// What the scans read by themselves, or what isn't the person's: the branches, the tags, what fetches brought, what jj
// keeps for itself, the changes it dropped among it (thread_jj_scan.go reads the others), what a store keeps for all of its
// worktrees (git_store.go), which stays when one of them goes, and what a mount's daemon keeps (evs_local_mount.go). The
// stash is one more (otherRefs).
var threadReadRefs = []string{
	GitBranchPrefix, GitTagPrefix, "refs/remotes/", "refs/prefetch/", "refs/jj/", gitStoreWorktreeRefs, "refs/ur/evs/", "refs/ur/import/", "refs/ur/queue/",
}

// The commits that refs of any other name hold: notes, and what a tool or an agent named by itself.
func (self *threadScan) otherRefs() ([]EvsGitOid, error) {
	refs, err := self.refs.List(gitRefsPrefix)
	if err != nil {
		return nil, err
	}
	refs = slices.DeleteFunc(refs, func(ref GitRef) bool {
		// the stash is one ref, and one whose name only begins like it is another
		return ref.Name == gitStashRef || slices.ContainsFunc(threadReadRefs, func(prefix string) bool { return strings.HasPrefix(ref.Name, prefix) })
	})
	return self.peelAll(threadRefOids(refs))
}

// Whether git packed a clone's refs again since the clone was made, as its gc does, so that a packed tag may be the clone's
// own. A clone packs the remote's right before it writes which branch the remote's HEAD is, a ref that is never packed.
// True where there is none to tell by.
func (self *threadScan) packedSinceClone() (bool, error) {
	packed, err := self.fileSystem.Lstat(gitPackedRefsName)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	const remotes = ".git/refs/remotes"
	entries, err := self.fileSystem.ReadDir(remotes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	cloned := time.Time{}
	for _, entry := range entries {
		// of several remotes the first one is the clone's
		info, err := self.fileSystem.Lstat(remotes + "/" + entry.Name() + "/HEAD")
		if err == nil && (cloned.IsZero() || info.ModTime().Before(cloned)) {
			cloned = info.ModTime()
		}
	}
	return cloned.Before(packed.ModTime()), nil
}
