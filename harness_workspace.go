//go:build !ios_extension && !sidecar_http && !js

// A local agent's workspace (DESIGN-COMPUTE §7.5, R-HARN-4, CO-6, IC-7, D-HARN-13): a temp directory the Harness makes
// for the agent, the OS temp directory on desktops and the app's cache directory on phones (HarnessHost,
// HARN-M11-10), removed when the agent's run ends; what is kept leaves through git push or evs_write. A run whose daemon
// or app stopped, or was cut off, has not ended: its files stay, and it is taken up again with them (reopenedWorkspace).
//
//   - Paths resolve beneath the workspace's root one component at a time without following a link out: the root is an
//     os.Root, which opens each component relative to its parent and refuses a symbolic link that resolves outside, so
//     there is no check-then-open race. Before that, a path is held to its form: `..`, an absolute host path, a drive
//     letter, a UNC path, a colon (an alternate data stream) and every .git component in every spelling git refuses
//     (harness_git_path.go) are refused, each by the component that fails, never by a host path. The rules are every
//     leg's (harness_workspace_path.go).
//   - The cap (HarnessSettings.WorkspaceDesktopByteCount, WorkspacePhoneByteCount) counts every file beneath the root,
//     the bundled git's worktrees among them, and is checked before a write lands, never after.
//   - Writes to one path go one at a time through the workspace's mutation queue, as Pi's withFileMutationQueue does.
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
	"strings"
	"sync"
)

// A local agent's cap on this leg, where no app's host names a phone: the desktop's.
func harnessLegWorkspaceByteCount(settings *HarnessSettings) int64 {
	return settings.WorkspaceDesktopByteCount
}

// One agent's workspace.
type harnessWorkspace struct {
	clock Clock
	// Present only in the agents' image. There is no daemon host path.
	container    harnessContainerFiles
	names        workspaceNames
	volume       harnessVolumeObserver
	hostPath     string
	root         *os.Root
	capByteCount int64

	// ends the watch for other programs' files and waits for its last scan; nil where none was started
	endWatch func()

	stateLock sync.Mutex
	removed   bool
	// the mutation queue: one write at a time per path
	pathLocks map[string]*sync.Mutex
}

// What a workspace's folder is named, with digits after it.
const harnessWorkspaceNamePrefix = "ur-harness-"

// Where args has its workspaces.
func harnessWorkspaceParent(args *harnessWorkspaceArgs) string {
	if args.Parent == "" {
		return os.TempDir()
	}
	return args.Parent
}

// A fresh workspace in args.Parent.
func newHarnessWorkspace(args *harnessWorkspaceArgs) (*harnessWorkspace, error) {
	hostPath, err := os.MkdirTemp(harnessWorkspaceParent(args), harnessWorkspaceNamePrefix)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(hostPath)
	if err != nil {
		os.RemoveAll(hostPath)
		return nil, err
	}
	return harnessWorkspaceOver(args, hostPath, root), nil
}

// The workspace left at hostPath by the Harness that made it, or an error where none stands there. The temporary folder
// may be one that other accounts write to, so only a folder of a workspace's own form is taken: this account's, closed
// to every other, and no link to another.
func openHarnessWorkspace(args *harnessWorkspaceArgs, hostPath string) (*harnessWorkspace, error) {
	digits, ok := strings.CutPrefix(filepath.Base(hostPath), harnessWorkspaceNamePrefix)
	if !ok || digits == "" || strings.Trim(digits, "0123456789") != "" {
		return nil, ErrHarnessWorkspaceRemoved
	}
	listed, err := os.Lstat(hostPath)
	if err != nil {
		return nil, err
	}
	if !listed.IsDir() {
		return nil, ErrHarnessWorkspaceRemoved
	}
	root, err := os.OpenRoot(hostPath)
	if err != nil {
		return nil, err
	}
	// what was opened, whatever took the name's place since
	held, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	// Windows and the like name no such account, and their temporary folder is the account's own
	account := os.Geteuid()
	if !os.SameFile(listed, held) || 0 <= account && (held.Mode().Perm() != 0o700 || gitStatDataOf(held).Uid != uint32(account)) {
		root.Close()
		return nil, ErrHarnessWorkspaceRemoved
	}
	return harnessWorkspaceOver(args, hostPath, root), nil
}

// A workspace over root, the folder at hostPath.
func harnessWorkspaceOver(args *harnessWorkspaceArgs, hostPath string, root *os.Root) *harnessWorkspace {
	return &harnessWorkspace{
		clock:        clockOrReal(args.Clock),
		volume:       args.volume,
		hostPath:     hostPath,
		root:         root,
		capByteCount: args.CapByteCount,
		pathLocks:    map[string]*sync.Mutex{},
	}
}

// The workspace a run is taken up again in, and whether it is the one the run left: its files as they were, where its
// folder still stands, else a fresh one. An app's folder may have moved with the app, so a folder no longer at the path
// recorded is looked for by its name where workspaces are now.
func (self *Harness) reopenedWorkspace(ctx context.Context, open *harnessOpenRun, profile HarnessProfile) (*harnessWorkspace, bool, error) {
	if open.Workspace != "" && profile == HarnessProfileLocal {
		args := self.workspaceArgs()
		for _, hostPath := range []string{open.Workspace, filepath.Join(harnessWorkspaceParent(args), filepath.Base(open.Workspace))} {
			workspace, err := self.watchedWorkspace(openHarnessWorkspace(args, hostPath))
			if err != nil {
				continue
			}
			if err := workspace.rescanNames("."); err != nil {
				// a find misses what was not read, until the next scan
				self.log.Warningf("[harness]the names of a run's files were not all read again")
			}
			return workspace, true, nil
		}
		self.log.Infof("[harness]a run is taken up again in a fresh workspace, the one it had gone or empty")
	}
	workspace, err := self.agentWorkspace(ctx)
	return workspace, false, err
}

// The path a run's record keeps to find the workspace again; empty for the agents' container's files, which are its own.
func (self *harnessWorkspace) keptPath() string {
	if self.container != nil {
		return ""
	}
	return self.hostPath
}

// Whether its files are the agents' container's own, in the agents' image, and not a directory of its own.
func (self *harnessWorkspace) inContainer() bool {
	return self.container != nil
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

// Ends this process's use of the workspace and leaves its files for the run, which the host's next Harness takes up
// with them. One that holds nothing is removed.
func (self *harnessWorkspace) leave() error {
	if self.container != nil {
		return self.Remove()
	}
	if entries, err := fs.ReadDir(self.root.FS(), "."); err == nil && len(entries) == 0 {
		return self.Remove()
	}
	return self.closeWorkspace(false)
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
	// a scan under way fails at its next name once the root is closed
	err := self.root.Close()
	if self.endWatch != nil {
		self.endWatch()
	}
	if err != nil {
		return err
	}
	if !remove {
		return nil
	}
	return os.RemoveAll(self.hostPath)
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

// What the workspace holds now, every regular file beneath its root counted, the bundled git's worktrees among them.
func (self *harnessWorkspace) Usage() (int64, error) {
	if err := self.usable(); err != nil {
		return 0, err
	}
	total := int64(0)
	err := fs.WalkDir(self.walkFS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			// a file gone since the listing counts nothing
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total, err
}

// Whether any folder holds a git repository.
func (self *harnessWorkspace) holdsClone() (bool, error) {
	if err := self.usable(); err != nil {
		return false, err
	}
	cloned := false
	err := fs.WalkDir(self.walkFS(), ".", func(name string, entry fs.DirEntry, err error) error {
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

// Opens a file of the workspace to read.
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
	file, err := self.root.Open(harnessWorkspaceHostName(held))
	return file, held, harnessWorkspaceError(err)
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
	info, err := self.root.Stat(harnessWorkspaceHostName(held))
	return info, held, harnessWorkspaceError(err)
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
		return nil, held, fmt.Errorf("%s is larger than %d bytes", held, limit)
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
	usage, err := self.Usage()
	if err != nil {
		return err
	}
	existing := int64(0)
	if info, err := self.root.Lstat(harnessWorkspaceHostName(held)); err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s is a directory", held)
		}
		if info.Mode().IsRegular() {
			existing = info.Size()
		}
	}
	if self.capByteCount < usage-existing+int64(len(data)) {
		return fmt.Errorf("%w: %d bytes held, %d asked, %d allowed", ErrHarnessWorkspaceFull, usage-existing,
			len(data), self.capByteCount)
	}
	if parent := path.Dir(held); parent != "." {
		if err := self.root.MkdirAll(harnessWorkspaceHostName(parent), 0o700); err != nil {
			return harnessWorkspaceError(err)
		}
	}
	started := self.volume.begin()
	if err := self.root.WriteFile(harnessWorkspaceHostName(held), data, 0o600); err != nil {
		return harnessWorkspaceError(err)
	}
	self.volume.end(started, int64(len(data)))
	info, _ := self.root.Lstat(harnessWorkspaceHostName(held))
	self.names.publishFile(held, data, self.clock.Now(), info)
	return nil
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
	entries, err := fs.ReadDir(self.walkFS(), held)
	return entries, held, harnessWorkspaceError(err)
}

// The workspace as a file system to walk, its root's view: links that resolve outside are refused there.
func (self *harnessWorkspace) walkFS() fs.FS {
	if self.container != nil {
		return self.container
	}
	return self.root.FS()
}

// Restore the absence of a file created by a slice or a child whose work is
// undone. Its canonical name is still held under the mutation lock.
func (self *harnessWorkspace) undoCreatedFile(held string) error {
	var err error
	if self.container != nil {
		err = self.container.remove(held)
	} else {
		err = harnessWorkspaceError(self.root.Remove(harnessWorkspaceHostName(held)))
	}
	if err == nil {
		self.names.withdrawFile(held)
	}
	return err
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
