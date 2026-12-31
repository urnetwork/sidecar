//go:build !ios_extension && !sidecar_http && !js

// A local agent's workspace (DESIGN-COMPUTE §7.5, R-HARN-4, CO-6, IC-7, D-HARN-13): a directory the Harness makes for
// the agent beside the instance's state (HarnessArgs.WorkspaceState), removed when the agent's run ends and everything
// in it is saved; what is kept leaves through git push or evs_write. A run whose daemon or app stopped, or was cut off,
// has not ended: its files stay, and it is taken up again with them (harness_workspace_reopen.go).
//
//   - Paths resolve beneath the workspace's root one component at a time without following a link out: the root is an
//     os.Root, which opens each component relative to its parent and refuses a symbolic link that resolves outside, so
//     there is no check-then-open race. Before that, a path is held to its form: `..`, an absolute host path, a drive
//     letter, a UNC path, a colon (an alternate data stream) and every .git component in every spelling git refuses
//     (harness_git_path.go) are refused, each by the component that fails, never by a host path. The rules are every
//     leg's (harness_workspace_path.go).
//   - The cap (HarnessSettings.WorkspaceDesktopByteCount, WorkspacePhoneByteCount) counts every file beneath the root,
//     the bundled git's worktrees among them, and is checked before a write lands, never after, against a running
//     total (harness_workspace_usage.go).
//   - Writes to one path go one at a time through the workspace's mutation queue, as Pi's withFileMutationQueue does.
//   - What stands at a path and is neither a file nor a directory, as a named pipe that a program of the run made, is
//     refused at once: no open waits for its other end, holding the path's lock.
//   - Nothing here starts a process or opens a socket (IC-7).
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// A local agent's cap on this leg, where no app's host names a phone: the desktop's.
func harnessLegWorkspaceByteCount(settings *HarnessSettings) int64 {
	return settings.WorkspaceDesktopByteCount
}

// One agent's workspace.
type harnessWorkspace struct {
	clock Clock
	// Present only in the agents' image. There is no daemon host path.
	container harnessContainerFiles
	names     workspaceNames
	volume    harnessVolumeObserver
	hostPath  string
	root      *os.Root
	// Its folder's lock, held until it is closed (harness_workspace_folder.go).
	lock         *harnessFolderLock
	capByteCount int64
	// How often the total and the names read the whole tree again.
	recountInterval time.Duration
	usage           workspaceUsage
	// When the names last read the whole tree.
	namesSurvey workspaceSurvey
	// Held by one read of the disk for the names until it published, so an older read never lands over a newer one.
	namesGate sync.Mutex

	// ends the watch for other programs' files and waits for its last scan; nil where none was started
	endWatch func()

	stateLock sync.Mutex
	removed   bool
	// the mutation queue: one write at a time per path
	pathLocks map[string]*sync.Mutex

	// held as a link is made or moved, and from the look at where a path lands until its file is open. Taken after a path's
	// lock and the count's, never before.
	linksLock sync.Mutex
}

// The directory workspaces stand in.
func (self *harnessWorkspaceArgs) parent() string {
	if self.Parent == "" {
		return os.TempDir()
	}
	return self.Parent
}

// The folder this device's agents have theirs in.
func (self *Harness) workspacesFolder() string {
	return self.workspaceArgs().parent()
}

// A fresh workspace in args.Parent.
func newHarnessWorkspace(args *harnessWorkspaceArgs) (*harnessWorkspace, error) {
	hostPath, lock, err := makeHarnessFolder(args.parent(), args.Owner)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(hostPath)
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(hostPath), lock.remove())
	}
	workspace := openedHarnessWorkspace(args, hostPath, root, lock)
	// the names of an empty directory are known
	workspace.namesSurvey.taken(workspace.namesSurvey.begin(workspace.clock.Now()))
	return workspace, nil
}

// The workspace whose folder an open run's record names, as the run left it: fs.ErrNotExist where it is gone. What it
// holds and its names are read from the disk again before their next use, and args' cap applies from then on.
func takeHarnessWorkspace(args *harnessWorkspaceArgs, name string) (*harnessWorkspace, error) {
	hostPath, lock, root, err := takeHarnessFolder(args.parent(), name, args.Owner)
	if err != nil {
		return nil, err
	}
	return openedHarnessWorkspace(args, hostPath, root, lock), nil
}

// The workspace on a folder that is held and open.
func openedHarnessWorkspace(args *harnessWorkspaceArgs, hostPath string, root *os.Root, lock *harnessFolderLock) *harnessWorkspace {
	return &harnessWorkspace{
		clock:           clockOrReal(args.Clock),
		volume:          args.volume,
		hostPath:        hostPath,
		root:            root,
		lock:            lock,
		capByteCount:    args.CapByteCount,
		recountInterval: args.RecountInterval,
		pathLocks:       map[string]*sync.Mutex{},
	}
}

// What the folder is called, as an open run's record names it: never its path, which iOS changes between starts. "" for
// a container's workspace, which has none here.
func (self *harnessWorkspace) folderName() string {
	if self.container != nil || self.hostPath == "" {
		return ""
	}
	return filepath.Base(self.hostPath)
}

// Whether its files are the agents' container's own, in the agents' image, and not a directory of its own.
func (self *harnessWorkspace) inContainer() bool {
	return self.container != nil
}

// Whether nothing stands in it; one that doesn't read holds something.
func (self *harnessWorkspace) empty() bool {
	directory, err := self.root.Open(".")
	if err != nil {
		return false
	}
	defer directory.Close()
	_, err = directory.Readdirnames(1)
	return errors.Is(err, io.EOF)
}

// The workspace's root on this host, for the bundled git's worktrees, which live beneath it; never shown to a model.
func (self *harnessWorkspace) HostPath() string {
	return self.hostPath
}

// The most it may hold.
func (self *harnessWorkspace) CapByteCount() int64 {
	return self.capByteCount
}

// Removes the workspace and everything in it, as its run ends. Every later use is refused.
func (self *harnessWorkspace) Remove() error {
	return self.closeWorkspace(true)
}

// Says in the folder's lock file whose it is, for a stop that leaves the folder without its run. session is what is known
// as it starts, so it counts as having read anything.
func (self *harnessWorkspace) leftBy(session *harnessFolderSession) error {
	if self.lock == nil {
		return nil
	}
	self.lock.mark.Session = session
	return self.lock.write()
}

// Closes the workspace and marks its folder as one whose work couldn't be saved, so no sweep takes it. session is the
// one that leaves it, nil to say what the folder's lock file says already.
func (self *harnessWorkspace) keep(session *harnessFolderSession) error {
	return errors.Join(self.lock.keep(session, self.clock.Now().UnixMilli()), self.closeWorkspace(false))
}

// Release the directory handle even when saving unsent work failed and its files must stay.
func (self *harnessWorkspace) closeWorkspace(remove bool) error {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.removed {
			return false
		}
		self.removed = true
		return true
	}()
	if !first {
		return nil
	}
	if self.container != nil {
		return self.container.Close()
	}
	closeRoot := func() error {
		// a scan under way fails at its next name once the root is closed
		err := self.root.Close()
		if self.endWatch != nil {
			self.endWatch()
		}
		return err
	}
	if !remove {
		return errors.Join(closeRoot(), self.lock.release())
	}
	if !self.empty() {
		// a mark that isn't written leaves half a folder standing where the removal is cut short, and nothing else
		_ = self.lock.goes()
	}
	if err := errors.Join(closeRoot(), os.RemoveAll(self.hostPath)); err != nil {
		// the next start's sweep takes what is left
		return errors.Join(err, self.lock.release())
	}
	return self.lock.remove()
}

// Nil while the workspace stands.
func (self *harnessWorkspace) usable() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.removed {
		return ErrHarnessWorkspaceRemoved
	}
	return nil
}

// The root's name for a held path, in the host's separators.
func harnessWorkspaceHostName(held string) string {
	return filepath.FromSlash(held)
}

// Whether any folder holds a git repository.
func (self *harnessWorkspace) holdsClone() (bool, error) {
	if err := self.usable(); err != nil {
		return false, err
	}
	cloned := false
	err := fs.WalkDir(self.wholeFS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			// a folder gone since the listing holds nothing
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if entry.IsDir() && entry.Name() == ".git" {
			cloned = true
			return fs.SkipAll
		}
		return nil
	})
	return cloned, err
}

// held's mutation lock, the queue a write to it waits in.
func (self *harnessWorkspace) pathLock(held string) *sync.Mutex {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lock, ok := self.pathLocks[held]
	if !ok {
		lock = &sync.Mutex{}
		self.pathLocks[held] = lock
	}
	return lock
}

// Runs mutate with held's mutation lock: one write at a time to a path, in the order they came.
func (self *harnessWorkspace) withMutation(held string, mutate func() error) error {
	lock := self.pathLock(held)
	lock.Lock()
	defer lock.Unlock()
	return mutate()
}

// Opens a file or a directory of the workspace to read; what is neither is refused, and never waited on.
func (self *harnessWorkspace) Open(name string) (*os.File, string, error) {
	if err := self.usable(); err != nil {
		return nil, "", err
	}
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	if self.container != nil {
		file, err := self.container.openFile(held)
		return file, held, harnessWorkspaceError(err)
	}
	var file *os.File
	err = self.lookAt(held, func() (err error) {
		file, err = self.root.OpenFile(harnessWorkspaceHostName(held), os.O_RDONLY|gitOpenNoWaitFlag, 0)
		return err
	})
	if err != nil {
		return nil, held, harnessWorkspaceError(err)
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		err = fmt.Errorf("%s is not a file", harnessShownName(held))
	}
	if err != nil {
		file.Close()
		return nil, held, harnessWorkspaceError(err)
	}
	return file, held, nil
}

// The file information of a path of the workspace, following a link that stays inside.
func (self *harnessWorkspace) Stat(name string) (fs.FileInfo, string, error) {
	if err := self.usable(); err != nil {
		return nil, "", err
	}
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	if self.container != nil {
		info, err := self.container.Stat(held)
		return info, held, harnessWorkspaceError(err)
	}
	var info fs.FileInfo
	err = self.lookAt(held, func() (err error) {
		info, err = self.root.Stat(harnessWorkspaceHostName(held))
		return err
	})
	return info, held, harnessWorkspaceError(err)
}

// Reads what is at held, where nothing is if a link leads from there to the working copies of /evs: their files are read at
// /evs, which marks a run that reads what others wrote.
func (self *harnessWorkspace) lookAt(held string, act func() error) error {
	return self.holdLinks(func() error {
		if harnessInCopies(self.landed(held)) {
			return fs.ErrNotExist
		}
		return act()
	})
}

// The bytes of a file of the workspace, at most limit of them; refuses a larger one.
func (self *harnessWorkspace) ReadFile(name string, limit int64) ([]byte, string, error) {
	file, held, err := self.Open(name)
	if err != nil {
		return nil, held, err
	}
	defer file.Close()
	started := self.volume.begin()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, held, harnessWorkspaceError(err)
	}
	if limit < int64(len(data)) {
		return nil, held, fmt.Errorf("%s is larger than %d bytes", harnessShownName(held), limit)
	}
	self.volume.end(started, int64(len(data)))
	return data, held, nil
}

// Writes data whole to a file of the workspace, making its parents, through the path's mutation queue; the cap is
// checked first, counting what the file holds now as freed, so a write past it never lands.
func (self *harnessWorkspace) WriteFile(name string, data []byte) (string, error) {
	if err := self.usable(); err != nil {
		return "", err
	}
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return "", err
	}
	if held == "." {
		return "", fmt.Errorf("%w: the workspace itself is no file", ErrHarnessWorkspacePath)
	}
	return held, self.withMutation(held, func() error {
		return self.writeWithMutation(held, data)
	})
}

// Writes held with its mutation lock held.
func (self *harnessWorkspace) writeWithMutation(held string, data []byte) error {
	if self.container != nil {
		return self.saveContainerFile(held, data, nil, false)
	}
	if info, err := self.root.Stat(harnessWorkspaceHostName(held)); err == nil {
		switch {
		case info.IsDir():
			return fmt.Errorf("%s is a directory", harnessShownName(held))
		case !info.Mode().IsRegular():
			return fmt.Errorf("%s is not a file", harnessShownName(held))
		}
	}
	err := self.replaceFile(held, int64(len(data)), func() error {
		started := self.volume.begin()
		if err := self.writeRegular(held, data); err != nil {
			return harnessWorkspaceError(err)
		}
		self.volume.end(started, int64(len(data)))
		return nil
	})
	if err != nil {
		if !errors.Is(err, ErrHarnessWorkspaceFull) {
			// what a failed write left is not what the names hold
			self.namesSurvey.forget()
		}
		return err
	}
	info, _ := self.root.Lstat(harnessWorkspaceHostName(held))
	self.names.publishFile(held, data, self.clock.Now(), info)
	return nil
}

// Runs act while no tool, script or git of ours makes or moves a link in the workspace, so that where a path lands stays
// so from the look at it until its file is open.
func (self *harnessWorkspace) holdLinks(act func() error) error {
	self.linksLock.Lock()
	defer self.linksLock.Unlock()
	return act()
}

// Where a path lands with its links followed.
func (self *harnessWorkspace) landed(held string) string {
	return harnessLinkedName(held, func(name string) (string, error) { return self.root.Readlink(harnessWorkspaceHostName(name)) })
}

// Refuses to write at a path that a link leads into what git keeps, which only git writes, or into the working copies of
// /evs, whose files are written at /evs.
func (self *harnessWorkspace) checkLanded(held string) error {
	landed := self.landed(held)
	switch {
	case harnessInCopies(landed):
		return fmt.Errorf("%w: %s leads by a link to a working copy of /evs", ErrHarnessWorkspacePath, harnessShownName(held))
	case harnessInGit(landed):
		return fmt.Errorf("%w: %s leads to %s by a link, and only git writes there", ErrHarnessWorkspacePath, harnessShownName(held), harnessShownName(landed))
	}
	return nil
}

// Writes data whole to the file at held, made with its folders where none stands, waiting on nothing that took its place
// meanwhile.
func (self *harnessWorkspace) writeRegular(held string, data []byte) error {
	var file *os.File
	err := self.holdLinks(func() (err error) {
		if err := self.checkLanded(held); err != nil {
			return err
		}
		if parent := path.Dir(held); parent != "." {
			if err := self.root.MkdirAll(harnessWorkspaceHostName(parent), 0o700); err != nil {
				return err
			}
		}
		file, err = self.root.OpenFile(harnessWorkspaceHostName(held), os.O_WRONLY|os.O_CREATE|os.O_TRUNC|gitOpenNoWaitFlag, 0o600)
		return err
	})
	if err != nil {
		return err
	}
	info, err := file.Stat()
	switch {
	case err != nil:
	case !info.Mode().IsRegular():
		err = fmt.Errorf("%s is not a file", harnessShownName(held))
	default:
		_, err = file.Write(data)
	}
	return errors.Join(err, file.Close())
}

// The entries of a directory of the workspace.
func (self *harnessWorkspace) ReadDir(name string) ([]fs.DirEntry, string, error) {
	if err := self.usable(); err != nil {
		return nil, "", err
	}
	held, err := harnessWorkspacePath(name)
	if err != nil {
		return nil, "", err
	}
	if self.container != nil {
		entries, err := fs.ReadDir(self.container, held)
		return entries, held, harnessWorkspaceError(err)
	}
	var entries []fs.DirEntry
	err = self.lookAt(held, func() (err error) {
		entries, err = fs.ReadDir(self.walkFS(), held)
		return err
	})
	return entries, held, harnessWorkspaceError(err)
}

// The workspace as a file system to walk, its root's view: links that resolve outside are refused there. The working
// copies of /evs aren't in it: what they hold is the network's, and its tools find it there (harness_copies.go).
func (self *harnessWorkspace) walkFS() fs.FS {
	if self.container != nil {
		return self.container
	}
	return harnessListedFS{FS: self.root.FS()}
}

// All that the workspace holds, the working copies too.
func (self *harnessWorkspace) wholeFS() fs.FS {
	if self.container != nil {
		return self.container
	}
	return self.root.FS()
}

// The names in the folder of the working copies.
func (self *harnessWorkspace) copyNames() []string {
	if self.container != nil || self.usable() != nil {
		return nil
	}
	entries, _ := fs.ReadDir(self.root.FS(), harnessCopiesFolder)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// A workspace's root without the working copies. A walk of it asks for no more than is here, and opens nothing for it.
type harnessListedFS struct {
	fs.FS
}

// The root's entries leave out the folder of the working copies.
func (self harnessListedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(self.FS, name)
	if name == "." {
		entries = slices.DeleteFunc(entries, func(entry fs.DirEntry) bool { return harnessInCopies(entry.Name()) })
	}
	return entries, err
}

// See fs.StatFS.
func (self harnessListedFS) Stat(name string) (fs.FileInfo, error) { return fs.Stat(self.FS, name) }

// See fs.ReadLinkFS.
func (self harnessListedFS) Lstat(name string) (fs.FileInfo, error) { return fs.Lstat(self.FS, name) }

// See fs.ReadLinkFS.
func (self harnessListedFS) ReadLink(name string) (string, error) { return fs.ReadLink(self.FS, name) }

// See fs.ReadFileFS.
func (self harnessListedFS) ReadFile(name string) ([]byte, error) { return fs.ReadFile(self.FS, name) }

// Restore the absence of a file created by a slice or a child whose work is
// undone. Its canonical name is still held under the mutation lock.
func (self *harnessWorkspace) undoCreatedFile(held string) error {
	if self.container != nil {
		err := self.container.remove(held)
		if err == nil {
			self.names.withdrawFile(held)
		}
		return err
	}
	if err := self.replaceFile(held, 0, func() error {
		return harnessWorkspaceError(self.root.Remove(harnessWorkspaceHostName(held)))
	}); err != nil {
		return err
	}
	return self.refreshNames(map[string]bool{held: false})
}

// Linux supplies this adapter only in the measured agents' image.
// All paths, including scan and editor paths, use the same descriptor.
type harnessContainerFiles interface {
	fs.ReadDirFS
	fs.StatFS
	io.Closer
	openFile(name string) (*os.File, error)
	write(name string, data, expected []byte, createOnly bool) (fs.FileInfo, error)
	remove(name string) error
	belongsTo(container HarnessContainer) bool
	admit(ctx context.Context) error
}

// Files whose paths start at the folder the agent's commands run in, once it
// has one, as a plan's outputs and git's names do.
type harnessFolderFiles interface {
	follow(folder string)
	// The same container's files again, for a holder with a folder of its own to close.
	again() (harnessContainerFiles, error)
}

// A confined write publishes the descriptor's result before returning.
// The container's filesystem enforces its volume limit. Edits and writes
// are also bounded by the single-file cap used for the tool's reads.
func (self *harnessWorkspace) saveContainerFile(held string, data, expected []byte, createOnly bool) error {
	if err := self.usable(); err != nil {
		return err
	}
	if int64(len(data)) > self.capByteCount {
		return ErrHarnessWorkspaceFull
	}
	info, err := self.container.write(held, data, expected, createOnly)
	if err != nil {
		return err
	}
	self.names.publishFile(held, data, info.ModTime(), info)
	return nil
}

// Starts the file tools' paths in folder of the container, and lists its files again. A workspace on this machine's own
// disk has no such folder.
func (self *harnessWorkspace) followFolder(folder string) error {
	files, ok := self.container.(harnessFolderFiles)
	if !ok {
		return nil
	}
	files.follow(folder)
	return self.rescanNames(".")
}

// Another workspace over the same container, for a copy that this one's sharers
// don't follow. A workspace on this machine's own disk has none, and answers nil.
func (self *harnessWorkspace) again() (*harnessWorkspace, error) {
	files, ok := self.container.(harnessFolderFiles)
	if !ok {
		return nil, nil
	}
	held, err := files.again()
	if err != nil {
		return nil, err
	}
	workspace := &harnessWorkspace{container: held, capByteCount: self.capByteCount, pathLocks: map[string]*sync.Mutex{}}
	workspace.names.enclave = self.names.enclave
	workspace.names.setDevice(self.names.snapshot().deviceId)
	return workspace, nil
}
