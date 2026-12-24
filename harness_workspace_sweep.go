//go:build !ios_extension && !sidecar_http && !js

// What a start removes of the workspaces earlier processes left (harness_workspace_folder.go; DESIGN-COMPUTE §7.5; owner
// decisions 1168, 1169): the folder of every run that is over, once the runs still open have taken theirs back.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// What a sweep takes.
type harnessFolderSweep struct {
	// The directory looked at, and whose folders in it.
	parent string
	owners *harnessWorkspaceOwners
	// Whether the device left the Harness's network, so that every folder of it goes.
	left bool
	// The folders that open runs name, or why not all can be told.
	named func() (map[string]bool, error)
	// Whether what is in a folder isn't saved, so that it is kept.
	unsaved func(ctx context.Context, hostPath string) bool
}

// Whether a folder with that mark is this sweep's to look at, and whether it goes whatever is in it.
func (self *harnessFolderSweep) takes(mark *harnessFolderMark) (bool, bool) {
	if mark.Instance == "" || mark.Instance != self.owners.owner.Instance || mark.Network == "" {
		return false, false
	}
	if !self.owners.networks[mark.Network] {
		return true, true
	}
	return mark.Network == self.owners.owner.Network, self.left
}

// Removes each folder that no open run names, nobody works in and holds nothing unsaved: how many went. One that can't
// be told or removed waits for the next start.
func (self *harnessFolderSweep) run(ctx context.Context) (int, error) {
	// each folder is held to the registry again once its lock is (take), so this only spares the locks
	open, _ := self.named()
	entries, err := os.ReadDir(self.parent)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	parent, err := os.OpenRoot(self.parent)
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	count := 0
	errs := []error{}
	for _, entry := range entries {
		name, isLock := strings.CutSuffix(entry.Name(), harnessWorkspaceLockSuffix)
		if !isLock || !harnessWorkspaceFolderName(name) || open[name] && !self.left {
			continue
		}
		if err := ctx.Err(); err != nil {
			return count, errors.Join(append(errs, err)...)
		}
		removed, err := self.take(ctx, parent, name)
		if removed {
			count += 1
		}
		errs = append(errs, err)
	}
	return count, errors.Join(errs...)
}

// Removes one folder and its lock file where they are this sweep's to take.
func (self *harnessFolderSweep) take(ctx context.Context, parent *os.Root, name string) (bool, error) {
	lock, err := lockHarnessFolder(parent, name)
	if err != nil {
		return false, nil
	}
	if lock.read() != nil {
		return false, lock.release()
	}
	ours, whole := self.takes(&lock.mark)
	if !ours || lock.mark.Kept && !whole {
		return false, lock.release()
	}
	if !whole {
		if open, err := self.named(); err != nil || open[name] {
			return false, errors.Join(err, lock.release())
		}
	}
	if _, err := statHarnessFolder(parent, name); err != nil {
		if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			// something else under the name, a link among them
			return false, lock.release()
		}
		// a stop between the two removals left the lock file alone
		return false, lock.remove()
	}
	if !whole && self.unsaved(ctx, filepath.Join(self.parent, name)) {
		if ctx.Err() != nil {
			return false, lock.release()
		}
		return false, errors.Join(lock.keep(), lock.release())
	}
	if err := parent.RemoveAll(name); err != nil {
		return false, errors.Join(err, lock.release())
	}
	return true, lock.remove()
}

// Removes what no open run needs of the workspaces an earlier process left, and the outside repositories' stores that
// stood for them alone. On a device that left the network every folder of it goes. Nothing while an app hasn't said
// where its workspaces are.
func (self *Harness) sweepWorkspaces(ctx context.Context) {
	registry, ok := self.openRuns.(harnessWorkspaceRegistry)
	if !ok || self.owners == nil || self.profile() != HarnessProfileLocal || harnessLegHosted() && self.appHost() == nil {
		return
	}
	owners := self.owners()
	if owners == nil {
		return
	}
	sweep := &harnessFolderSweep{parent: self.workspaceArgs().parent(), owners: owners, left: self.leftNetwork(),
		named: registry.workspaceNames, unsaved: self.workspaceUnsaved}
	count, err := sweep.run(ctx)
	if err != nil && ctx.Err() == nil {
		// a path may be in the error, so it is not said (I-13)
		self.log.Warningf("[harness]a leftover workspace was not removed; it is tried again at the next start")
	}
	if leaver, ok := self.network.(harnessGitStoreLeaver); ok && 0 < count {
		leaver.leaveGitHostStores(ctx)
	}
}

// Whether a repository in a workspace holds work that stands nowhere else, by its own files alone: what the last fetch
// and push left says what its remote has. One that doesn't read does.
func (self *Harness) workspaceUnsaved(ctx context.Context, hostPath string) bool {
	settings := threadSettingsOr(self.settings.Threads)
	ctx, cancel := context.WithTimeout(ctx, settings.EndCheckTimeout)
	defer cancel()
	repositories, err := ThreadFindRepositories(ctx, hostPath, settings.FolderDepth, settings.Scan)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(repositories, func(repository string) bool {
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repository, Settings: settings})
		return err != nil || scan.Unverified != nil || slices.ContainsFunc(scan.Findings, func(finding *Thread) bool {
			// a branch that is pushed and not merged is saved
			return finding.Unverified || finding.What != ThreadWhatUnmerged && finding.What != ThreadWhatPullRequest
		})
	})
}
