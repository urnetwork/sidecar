//go:build !ios_extension && !sidecar_http && !js

// What of a network stands on this device and nowhere else, for the page that erases the network here and for ur erase
// (owner decisions 1177, 1181, 1458): both say it before the person confirms, since it goes too. How many sessions have
// such work, and how many changes the store doesn't have.
//
//	which    the folders such an erase takes: those of this installation in the network, open sessions' among them, also
//	         where an earlier device of it left one. A folder whose lock file doesn't read, or names another installation,
//	         stays after the erase and doesn't count
//	unsaved  by the rule that keeps a folder at a start (harnessFolderUnsaved)
//	unread   a folder that can't be read to the end is counted apart, and a place that can't be listed is an error:
//	         neither is ever told as nothing unsaved
//	no lock  it only reads, and takes no folder's lock, so no session and no sweep waits for it
//	changes  the write queue's: those that wait for the store and those the store didn't take, which wait for the person
//	         (evs_queue_conflict.go). Where no queue runs, as while the device is locked or for a network that a phone was
//	         signed out of, the names of its files alone tell, with no key: each waiting change has one, and an ended
//	         change's may hold one that waits for the person, so with any of those the count is unread

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// A repository in a workspace's folder that the scan couldn't read, or not to the end.
var errHarnessFolderUnread = errors.New("a repository in the workspace folder doesn't read")

// An app that runs agents and hasn't said where their folders are.
var errHarnessFoldersUnknown = errors.New("where the sessions' folders are isn't known")

// What isn't saved of a network on this device. A session and the subagents that work in its folder count
// once, and a subagent with a folder of its own counts for itself.
type SidecarUnsavedWork struct {
	// The sessions with work that stands nowhere else.
	SessionCount int `json:"session_count"`
	// The sessions whose folder couldn't be read to the end, so they may have such work. None is in SessionCount.
	UnreadCount int `json:"unread_count"`
	// Changes made here that the store doesn't have: those that wait for it, and those it didn't take, kept until the
	// person decides. They go with this device's data.
	ChangeCount int `json:"change_count,omitempty"`
	// There may be more of them than ChangeCount: they couldn't be read, or not all.
	ChangesUnread bool `json:"changes_unread,omitempty"`
}

// The unsaved work of this Sidecar's network on this device. An error says that it couldn't be told.
func (self *Sidecar) UnsavedWork(ctx context.Context) (*SidecarUnsavedWork, error) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return &SidecarUnsavedWork{}, nil
	}
	reading := &harnessUnsavedReading{parent: self.instance.workspaceDirectory()}
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err == nil {
		harness := component.harness
		if !harness.workspacesPlaced() {
			return nil, errHarnessFoldersUnknown
		}
		reading.parent, reading.held, reading.settings = harness.workspaceArgs().parent(), harness.heldFolders(), harness.settings.Threads
	} else if reading.parent == "" && harnessLegHosted() {
		return nil, errHarnessFoldersUnknown
	}
	work, err := reading.read(ctx, self.instance, *networkId)
	if err != nil {
		return nil, err
	}
	work.ChangeCount, work.ChangesUnread = self.UnsavedChangeCount()
	return work, nil
}

// Sidecar.UnsavedWork of the state behind args, where no Sidecar of networkId runs: a phone's, once the deletion signed
// its person out. workspaceDirectory is where the app lets its agents work where that state has no place for them, ""
// for the OS's temp directory. No key is read, so a locked key store holds nothing up.
func SidecarStateUnsavedWork(ctx context.Context, args *SidecarInstanceArgs, workspaceDirectory string, networkId Id) (*SidecarUnsavedWork, error) {
	instance, err := NewSidecarInstance(ctx, args)
	if err != nil {
		return nil, err
	}
	defer instance.Close()
	work, err := (&harnessUnsavedReading{parent: cmp.Or(instance.workspaceDirectory(), workspaceDirectory)}).read(ctx, instance, networkId)
	if err != nil {
		return nil, err
	}
	work.ChangeCount, work.ChangesUnread = instance.changesUnopened(networkId)
	return work, nil
}

// The folders this process holds the locks of, by name: those its open runs work in, and kept ones it is saving.
func (self *Harness) heldFolders() map[string]*harnessFolderMark {
	held := self.kept.marks()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, agent := range self.agents {
		if lock := agent.workspace.lock; lock != nil {
			// what doesn't change while it is held
			held[agent.workspace.folderName()] = &harnessFolderMark{MadeMs: lock.mark.MadeMs, harnessWorkspaceOwner: lock.owner()}
		}
	}
	return held
}

// One count.
type harnessUnsavedReading struct {
	// The directory the folders stand in, "" for the OS's temp directory.
	parent string
	// What the lock files that this process holds say. On Windows nobody else can read one of those.
	held map[string]*harnessFolderMark
	// Nil for the defaults.
	settings *ThreadSettings
}

// Counts this network's session folders that hold unsaved work, and those that couldn't be checked.
func (self *harnessUnsavedReading) read(ctx context.Context, instance *SidecarInstance, networkId Id) (*SidecarUnsavedWork, error) {
	document := instance.currentDocument()
	if document == nil {
		return nil, ErrSidecarStoreFailed
	}
	work := &SidecarUnsavedWork{}
	directory := (&harnessWorkspaceArgs{Parent: self.parent}).parent()
	parent, err := os.OpenRoot(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return work, nil
	}
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name, isLock := strings.CutSuffix(entry.Name(), harnessWorkspaceLockSuffix)
		if !isLock || !harnessWorkspaceFolderName(name) {
			continue
		}
		mark := self.held[name]
		if mark == nil {
			if mark, err = readHarnessFolderMark(parent, name); err != nil {
				continue
			}
		}
		if !document.workspaceOf(mark, networkId) || mark.Going {
			continue
		}
		if _, err := statHarnessFolder(parent, name); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		switch unsaved, err := harnessFolderUnsaved(ctx, self.settings, filepath.Join(directory, name), mark.MadeMs/1000); {
		case unsaved:
			work.SessionCount += 1
		case err != nil:
			work.UnreadCount += 1
		}
	}
	return work, nil
}

// Whether a folder of that mark is one of this installation in networkId, whichever device it was there.
func (self *sidecarStateDocument) workspaceOf(mark *harnessFolderMark, networkId Id) bool {
	return mark.Instance == workspaceOwnerName(self.InstanceId, Id{}) && mark.Network == workspaceOwnerName(self.InstanceId, networkId)
}

// The devices this installation was in networkId whose folders stand where its Harness keeps them. Those that can't be
// listed are left out: the sweep, which can't list them either, says that something is left.
func (self *SidecarInstance) workspaceDevicesStanding(document *sidecarStateDocument, networkId Id) []string {
	directory := (&harnessWorkspaceArgs{Parent: self.workspaceDirectory()}).parent()
	parent, err := os.OpenRoot(directory)
	if err != nil {
		return nil
	}
	defer parent.Close()
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil
	}
	devices := []string{}
	for _, entry := range entries {
		name, isLock := strings.CutSuffix(entry.Name(), harnessWorkspaceLockSuffix)
		if !isLock || !harnessWorkspaceFolderName(name) {
			continue
		}
		// one that a session of this process holds doesn't read on Windows: it is the device's of now, which its record names
		mark, err := readHarnessFolderMark(parent, name)
		if err == nil && document.workspaceOf(mark, networkId) && mark.Device != "" && !slices.Contains(devices, mark.Device) {
			devices = append(devices, mark.Device)
		}
	}
	return devices
}

// What the lock file of the folder of that name in parent says, whoever holds it.
func readHarnessFolderMark(parent *os.Root, name string) (*harnessFolderMark, error) {
	lockName := name + harnessWorkspaceLockSuffix
	listed, err := parent.Lstat(lockName)
	if err != nil {
		return nil, err
	}
	if !listed.Mode().IsRegular() || !harnessFolderOurs(listed) {
		return nil, fs.ErrNotExist
	}
	file, err := parent.OpenFile(lockName, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(listed, opened) {
		return nil, fs.ErrNotExist
	}
	lock := &harnessFolderLock{file: file}
	if err := lock.read(); err != nil {
		return nil, err
	}
	return &lock.mark, nil
}

// Whether a repository in the folder at hostPath, made at since (ThreadScanArgs.AloneSince), holds work that stands
// nowhere else, by its own files alone: what the last fetch and push left says what its remote has. An error where none
// was found and a part couldn't be read. nil settings are the defaults.
func harnessFolderUnsaved(ctx context.Context, settings *ThreadSettings, hostPath string, since int64) (bool, error) {
	settings = threadSettingsOr(settings)
	ctx, cancel := context.WithTimeout(ctx, settings.EndCheckTimeout)
	defer cancel()
	repositories, unread := threadFindFolderRepositories(ctx, hostPath)
	for _, directory := range repositories.gitDirectories {
		count, err := threadGitDirectoryAlone(ctx, directory, since, settings)
		if 0 < count {
			return true, nil
		}
		unread = errors.Join(unread, err)
	}
	for _, repository := range repositories.worktrees {
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repository, Settings: settings, AloneSince: &since})
		if err != nil {
			unread = errors.Join(unread, err)
			continue
		}
		if 0 < scan.AloneCount {
			return true, nil
		}
		if scan.Unverified != nil {
			unread = errors.Join(unread, errHarnessFolderUnread)
		}
		for _, finding := range scan.Findings {
			if finding.Unverified {
				unread = errors.Join(unread, errHarnessFolderUnread)
			} else if finding.What != ThreadWhatUnmerged && finding.What != ThreadWhatPullRequest {
				// a branch that is pushed and not merged is saved
				return true, nil
			}
		}
	}
	return false, unread
}
