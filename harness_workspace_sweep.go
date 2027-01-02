//go:build !ios_extension && !sidecar_http && !js

// What a start removes of the workspaces earlier processes left (harness_workspace_folder.go; DESIGN-COMPUTE §7.5; owner
// decisions 1168, 1169, 1177): the folder of every run that is over, once the runs still open have taken theirs back. What
// isn't saved in one is never the sweep's to take: such a folder stays until the person says otherwise.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// What a sweep may do with a folder.
type harnessFolderFate int

const (
	// Somebody else's, or nobody's that can be told.
	harnessFolderNotOurs harnessFolderFate = iota
	// It goes unless an open run names it or something in it isn't saved.
	harnessFolderMayBeOpen
	// No run goes on in it here: it goes unless something in it isn't saved.
	harnessFolderOver
	// It goes whatever is in it: the person had the network erased from this device, or its removal had begun.
	harnessFolderErased
)

// What a sweep takes.
type harnessFolderSweep struct {
	// The directory looked at, and whose folders in it.
	parent string
	owners *harnessWorkspaceOwners
	// Whether the device left the Harness's network, so that none of its runs goes on here.
	left bool
	// Whether to finish with what was erased, and look at nothing else.
	erasedOnly bool
	// The folders that open runs name, or why not all can be told.
	named func() (map[string]bool, error)
	nowMs int64
	// Whether what is in a folder made at since isn't saved, so that it is kept.
	unsaved func(ctx context.Context, hostPath string, since int64) bool
}

// What may be done with a folder of that mark.
func (self *harnessFolderSweep) fate(mark *harnessFolderMark) harnessFolderFate {
	owner := &self.owners.owner
	switch {
	case mark.Instance == "" || mark.Instance != owner.Instance:
		return harnessFolderNotOurs
	case mark.Going || self.owners.erased[mark.Device]:
		return harnessFolderErased
	case mark.Network == "" || self.erasedOnly || self.owners.kept[mark.Device]:
		return harnessFolderNotOurs
	case mark.Network == owner.Network && !self.left:
		return harnessFolderMayBeOpen
	case mark.Network != owner.Network && self.owners.networks[mark.Network]:
		// that network's own Harness looks after it
		return harnessFolderNotOurs
	}
	return harnessFolderOver
}

// Removes each folder that no open run names, nobody works in and holds nothing unsaved: how many went. One that can't
// be told or removed waits for the next start.
func (self *harnessFolderSweep) run(ctx context.Context) (int, error) {
	// each folder is held to the registry again once its lock is (take), so this only spares the locks
	open := map[string]bool{}
	if !self.left && !self.erasedOnly {
		open, _ = self.named()
	}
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
		if !isLock || !harnessWorkspaceFolderName(name) || open[name] {
			continue
		}
		if mark, err := self.mark(name); err == nil && mark.Kept && self.fate(mark) != harnessFolderErased {
			// it stays, and its lock is for what the person does with it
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
		return false, self.missed(parent, name, err)
	}
	if lock.read() != nil {
		return false, lock.release()
	}
	fate := self.fate(&lock.mark)
	if fate == harnessFolderNotOurs || lock.mark.Kept && fate != harnessFolderErased {
		return false, lock.release()
	}
	if fate == harnessFolderMayBeOpen {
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
	if fate != harnessFolderErased {
		if self.unsaved(ctx, filepath.Join(self.parent, name), lock.madeSeconds()) {
			if ctx.Err() != nil {
				return false, lock.release()
			}
			return false, errors.Join(lock.keep(nil, self.nowMs), lock.release())
		}
		if err := lock.goes(); err != nil {
			return false, errors.Join(err, lock.release())
		}
	}
	return removeHarnessFolder(parent, name, lock)
}

// What it means for the sweep that the lock of the folder of that name wasn't to be had: err where the folder was to go
// whatever is in it, so that nobody is told it went; nil where it is gone or stays for somebody else.
func (self *harnessFolderSweep) missed(parent *os.Root, name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	mark, readErr := readHarnessFolderMark(parent, name)
	switch {
	case errors.Is(readErr, fs.ErrNotExist):
		return nil
	case readErr == nil && self.fate(mark) == harnessFolderErased:
		return err
	case readErr != nil && self.erasedOnly && !errors.Is(err, errHarnessFolderHeld):
		// whose it is can't be told. One that is held and doesn't read is a session's that is just being made
		return err
	}
	return nil
}

// Removes a folder whose lock file says that it goes, and that file, its lock held: whether the folder went.
func removeHarnessFolder(parent *os.Root, name string, lock *harnessFolderLock) (bool, error) {
	if err := parent.RemoveAll(name); err != nil {
		return false, errors.Join(err, lock.release())
	}
	return true, lock.remove()
}

// Whether a folder of that name and mark is one that stays for the person to say about: kept, ours to show, and no open
// run's, which has taken it back or will.
func (self *harnessFolderSweep) keeps(name string, mark *harnessFolderMark) bool {
	if !mark.Kept {
		return false
	}
	switch self.fate(mark) {
	case harnessFolderOver:
		return true
	case harnessFolderMayBeOpen:
		open, err := self.named()
		return err == nil && !open[name]
	}
	return false
}

// Whether a folder is one to show the person, and theirs to act on: one that keeps says of, and a kept one of which nobody
// can tell whether an open run names it. Whoever works in it has its lock.
func (self *harnessFolderSweep) shows(name string, mark *harnessFolderMark) bool {
	if self.keeps(name, mark) {
		return true
	}
	if !mark.Kept || self.fate(mark) != harnessFolderMayBeOpen {
		return false
	}
	_, err := self.named()
	return err != nil
}

// Whether the folder an open run names was being removed as the app ended. Only a run that somebody closed gives its
// folder up, once what is in it is saved, so that run is over.
func (self *Harness) workspaceGoing(open *harnessOpenRun) bool {
	if self.profile() != HarnessProfileLocal || !harnessWorkspaceFolderName(open.Workspace) {
		return false
	}
	parent, err := os.OpenRoot(self.workspaceArgs().parent())
	if err != nil {
		return false
	}
	defer parent.Close()
	mark, err := readHarnessFolderMark(parent, open.Workspace)
	return err == nil && mark.Going
}

// Removes what no open run needs of the workspaces an earlier process left, and the outside repositories' stores that
// stood for them alone. Nothing while an app hasn't said where its workspaces are.
func (self *Harness) sweepWorkspaces(ctx context.Context) {
	self.sweepWorkspacesOf(ctx, false)
}

// See sweepWorkspaces; with erasedOnly it finishes with what the person had erased here, and looks at nothing else. False
// where something it was to take still stands.
func (self *Harness) sweepWorkspacesOf(ctx context.Context, erasedOnly bool) bool {
	sweep := self.folderSweep(erasedOnly)
	if sweep == nil {
		return true
	}
	if erasedOnly {
		// a folder that something works in is passed over
		self.kept.interrupt()
	}
	count, err := self.kept.sweep(ctx, sweep)
	if err != nil && ctx.Err() == nil {
		// a path may be in the error, so it is not said (I-13)
		self.log.Warningf("[harness]a leftover workspace was not removed; it is tried again at the next start")
	}
	if 0 < count {
		self.foldersRemoved(ctx)
	}
	self.kept.wake(self)
	return err == nil
}

// The outside repositories' stores that stood for removed folders alone go too.
func (self *Harness) foldersRemoved(ctx context.Context) {
	if leaver, ok := self.network.(harnessGitStoreLeaver); ok {
		leaver.leaveGitHostStores(ctx)
	}
}

// What this device's workspaces are told apart by, nil where it has none or an app hasn't said where they are.
func (self *Harness) folderSweep(erasedOnly bool) *harnessFolderSweep {
	registry, ok := self.openRuns.(harnessWorkspaceRegistry)
	if !ok || self.owners == nil || self.profile() != HarnessProfileLocal || !self.workspacesPlaced() {
		return nil
	}
	owners := self.owners()
	if owners == nil {
		return nil
	}
	return &harnessFolderSweep{parent: self.workspaceArgs().parent(), owners: owners, left: self.leftNetwork(), erasedOnly: erasedOnly,
		named: registry.workspaceNames, unsaved: self.workspaceUnsaved, nowMs: self.clock.Now().UnixMilli()}
}

// Whether the person had the network of a workspace erased from this device, so that it goes with what isn't saved.
func (self *Harness) workspaceErased(workspace *harnessWorkspace) bool {
	if self.owners == nil {
		return false
	}
	owners := self.owners()
	return owners != nil && owners.erased[workspace.lock.owner().Device]
}

// Whether a workspace made at since has to stay for what isn't saved in it (harnessFolderUnsaved): one that doesn't read
// does.
func (self *Harness) workspaceUnsaved(ctx context.Context, hostPath string, since int64) bool {
	unsaved, err := harnessFolderUnsaved(ctx, self.settings.Threads, hostPath, since)
	return unsaved || err != nil
}
