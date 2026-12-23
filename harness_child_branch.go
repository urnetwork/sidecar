//go:build !ios_extension && !sidecar_http && !js

// A writer starts from its parent's local git HEAD (§34.8). Follow the
// committed graph only. A second checkout has no access to the original
// index, hooks, untracked files or local changes.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
)

// The full run ids in compact form leave the sidecar-owned ur/<uuid> namespace alone.
func harnessChildBranchName(parentId Id, childId Id) string {
	return "ur/" + hex.EncodeToString(parentId[:]) + "/" + hex.EncodeToString(childId[:])
}

// Keep the parent alive until the child has finished all local checkouts.
func (self *harnessAgent) copyParentBranches(ctx context.Context, parent *harnessAgent) error {
	held, err := parent.workspaceRef.acquire()
	if err != nil {
		return err
	}
	defer held.release()
	branch := harnessChildBranchName(parent.run.Id(), self.run.Id())
	return fs.WalkDir(held.workspace.root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.IsDir() || entry.Name() != ".git" {
			return nil
		}
		dir := path.Dir(name)
		if err := self.copyParentBranch(ctx, held.workspace, dir, branch); err != nil {
			return fmt.Errorf("copy parent worktree %q: %w", dir, err)
		}
		return fs.SkipDir
	})
}

// Read the parent's state without opening its repository for mutation.
// A plain directory or a local repository without a remote has no branch to return.
func (self *harnessAgent) copyParentBranch(ctx context.Context, parent *harnessWorkspace, dir string, branch string) error {
	root, err := parent.root.OpenRoot(gitOsName(dir))
	if err != nil {
		return err
	}
	defer root.Close()
	source := &gitOsFileSystem{root: root}
	settings := DefaultGitSettings()
	data, err := gitReadFile(source, gitStateName, settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	state := &gitRepositoryState{}
	if err := json.Unmarshal(data, state); err != nil || state.Version != gitRepositoryStateVersion {
		return ErrGitNoRepository
	}
	if state.Remote == "" {
		return nil
	}
	remote, err := ParseGitRemoteUrl(state.Remote)
	if err != nil {
		return err
	}
	storeDirectory := self.run.harness.gitStoreDirectory(remote)
	view, err := openGitView(source, settings, self.run.harness.gitStoreDirectory)
	if err != nil {
		return err
	}
	defer view.Close()
	head, err := view.refs.ResolveHead()
	if err != nil || head == nil {
		return err
	}
	untrusted := gitWorktreeUntrusted(source)
	if untrusted {
		if err := self.run.Taint(ctx, RunTaintUntrustedData); err != nil {
			return err
		}
	}
	target, closeTarget, err := newGitWorkspaceFileSystem(self.workspace, dir)
	if err != nil {
		return err
	}
	defer closeTarget()
	repo, err := InitGitRepository(ctx, &GitInitArgs{
		FileSystem: target, Settings: settings, Remote: state.Remote, Sparse: state.Sparse,
	})
	if err != nil {
		return err
	}
	if state.Lazy && !repo.state.Lazy {
		repo.state.Lazy = true
		if err := repo.saveState(); err != nil {
			return err
		}
	}
	if untrusted {
		if err := gitMarkUntrusted(target); err != nil {
			return err
		}
	}
	if host := self.workspace.HostPath(); storeDirectory != "" && host != "" {
		taint := func(ctx context.Context) error {
			if err := self.run.Taint(ctx, RunTaintUntrustedData); err != nil {
				return err
			}
			return gitMarkUntrusted(target)
		}
		if err := repo.borrowFrom(storeDirectory, filepath.Join(host, gitOsName(dir)), true, taint); err != nil {
			return err
		}
	}
	defer repo.Close()
	if err := harnessCopyGitGraph(ctx, view, repo, *head); err != nil {
		return err
	}
	if _, err := repo.Switch(ctx, branch, true, head.String()); err != nil {
		return err
	}
	self.branches = append(self.branches, harnessChildBranch{directory: dir, name: branch, remote: remote.String()})
	return nil
}

// Stream and rehash every reachable object of the parent's own once. What it
// borrows from the device's store the child borrows too, under the same
// roots, so only work no push carried yet is copied. An omitted sparse blob
// keeps its authenticated locator, so launching a child never fetches it.
func harnessCopyGitGraph(ctx context.Context, view *GitRepository, repo *GitRepository, head EvsGitOid) error {
	store := view.objects
	if view.borrow != nil {
		borrows, release, err := repo.holdStore(ctx)
		if err != nil {
			return err
		}
		defer release()
		if !borrows {
			return ErrGitStoreAway
		}
		parentId, err := ParseId(view.borrow.state.Id)
		if err != nil {
			return err
		}
		tips, err := repo.objects.lent.registeredTips(parentId)
		if err != nil {
			return err
		}
		if err := repo.registerTips(tips); err != nil {
			return err
		}
	}
	seen := map[EvsGitOid]bool{}
	pending := []EvsGitOid{head}
	for 0 < len(pending) {
		if err := ctx.Err(); err != nil {
			return err
		}
		oid := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[oid] {
			continue
		}
		seen[oid] = true
		if !store.Local(oid) {
			if store.borrowed(oid) {
				// and all it names: what the parent keeps itself is settled whole or not at all
				continue
			}
			locator, err := view.promises.read(oid)
			if err != nil {
				return err
			}
			if locator != nil {
				if err := repo.promises.record(locator); err != nil {
					return err
				}
				continue
			}
		}
		kind, size, reader, err := store.OpenGitObject(ctx, oid)
		if err != nil {
			return err
		}
		copied, writeErr := repo.objects.WriteGitObjectFrom(kind, reader, size)
		closeErr := reader.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return err
		}
		if copied != oid {
			return ErrGitObjectCorrupt
		}
		switch kind {
		case evsGitCommitKind:
			commit, err := store.ReadCommit(ctx, oid)
			if err != nil {
				return err
			}
			pending = append(pending, commit.ParentOids...)
			pending = append(pending, commit.TreeOid)
		case evsGitTreeKind:
			entries, err := store.ReadTree(ctx, oid)
			if err != nil {
				return err
			}
			for _, entry := range entries {
				if entry.CanonMode != EvsGitModeGitlink {
					pending = append(pending, entry.Oid)
				}
			}
		}
	}
	if repo.objects.admission != nil {
		// the parent's judged history, whose mark the child already carries
		repo.objects.admission.add(head)
	}
	return repo.promises.finish(repo.objects.here)
}
