//go:build linux && (ur_enclave || sidecar_testhooks) && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

// The measured daemon alone holds the container root. Every lookup is
// relative to a pinned descriptor. Refuse magic links, crossing a mount,
// and aliases of unadmitted paths, including the daemon socket, device
// files, the read-only CLI and arbitrary paths through procfs.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Only this leg adds the enclave profile to file tools.
func harnessFileProfiles() []HarnessProfile {
	return []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}
}

// The local profile keeps its existing tool and optional interfaces.
func harnessProfileFileTool(harness *Harness, tool HarnessTool) HarnessTool {
	if harness.profile() == HarnessProfileLocal {
		return tool
	}
	return &harnessEnclaveFileTool{HarnessTool: tool, container: harness.container}
}

// One role and one namespace for the life of an admitted agent.
type harnessEnclaveFiles struct {
	role    *enclaveHarnessRole
	service *enclaveHarnessService
	root    *os.File
	uid     uint32
	gid     uint32
	// The maximum bytes a comparison or edit may read.
	limit int64
	// A test's hook between the look for a folder that isn't there and the
	// making of it, nil outside tests.
	folderMissing func(held string)

	stateLock sync.Mutex
	// The folder the agent's commands run in, which its paths start from, or
	// empty for the container's root.
	folder string
}

// A reopened agent must obtain a fresh descriptor from this incarnation,
// even when the agent id or its old paths are unchanged.
func (self *Harness) agentWorkspace(ctx context.Context) (*harnessWorkspace, error) {
	args := self.workspaceArgs()
	if self.profile() == HarnessProfileLocal {
		return self.watchedWorkspace(newHarnessWorkspace(args))
	}
	role, ok := self.container.(*enclaveHarnessRole)
	if !ok || role == nil {
		return harnessRolelessWorkspace(args)
	}
	role.stateLock.Lock()
	service := role.active
	role.stateLock.Unlock()
	if service == nil || service.ctx.Err() != nil {
		return nil, ErrHarnessContainerUnavailable
	}
	if err := service.check(ctx); err != nil {
		return nil, err
	}
	container, ok := service.container.(*EnclaveContainer)
	if !ok || container == nil || container.plan == nil || container.plan.UidBase == 0 {
		return nil, ErrHarnessContainerUnavailable
	}
	root, err := container.RootHandle()
	if err != nil {
		return nil, err
	}
	files := &harnessEnclaveFiles{role: role, service: service, root: root, uid: container.plan.UidBase, gid: container.plan.UidBase, limit: args.CapByteCount}
	workspace := &harnessWorkspace{container: files, capByteCount: args.CapByteCount, pathLocks: map[string]*sync.Mutex{}}
	workspace.names.enclave = true
	if net, ok := self.network.(*harnessSidecarNetwork); ok && net != nil && net.sidecar != nil {
		if identity := net.sidecar.currentIdentity(); identity != nil {
			workspace.names.setDevice(identity.SidecarId)
		}
	}
	if workspace.names.deviceId == (Id{}) {
		workspace.Remove()
		return nil, ErrHarnessContainerUnavailable
	}
	// Read names before publishing the workspace. find subsequently reads
	// only immutable snapshots, including completed writes and rescans.
	if err := workspace.rescanNames("."); err != nil {
		workspace.Remove()
		return nil, err
	}
	return workspace, nil
}

// Never retain a role over an expired or replaced incarnation.
func (self *harnessEnclaveFiles) belongsTo(container HarnessContainer) bool {
	if self == nil || self.role == nil || self.role != container || self.service == nil || self.service.ctx.Err() != nil {
		return false
	}
	self.role.stateLock.Lock()
	defer self.role.stateLock.Unlock()
	return self.role.active == self.service
}

// Recheck the live role before exposing the file handle and notify
// the same lifecycle owner that records a shell call.
func (self *harnessEnclaveFiles) admit(ctx context.Context) error {
	if !self.belongsTo(self.role) || ctx.Err() != nil || self.service.check == nil || self.service.mark == nil {
		return ErrHarnessContainerUnavailable
	}
	if err := self.service.check(ctx); err != nil {
		return err
	}
	self.service.mark()
	if !self.belongsTo(self.role) {
		return ErrHarnessContainerUnavailable
	}
	return nil
}

// Removing an agent never removes a container's files.
func (self *harnessEnclaveFiles) Close() error { return self.root.Close() }

// The same root of the same container, with a folder and a descriptor of its own.
func (self *harnessEnclaveFiles) again() (harnessContainerFiles, error) {
	fd, err := unix.FcntlInt(self.root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &harnessEnclaveFiles{role: self.role, service: self.service, root: os.NewFile(uintptr(fd), self.root.Name()), uid: self.uid, gid: self.gid, limit: self.limit}, nil
}

// Start every path at the folder the agent's commands run in.
func (self *harnessEnclaveFiles) follow(folder string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.folder = strings.TrimPrefix(folder, "/")
}

// The descriptor holds the same mount throughout an operation. Refuse
// aliasing even inside the image so a link cannot impersonate a regular
// file in the editor or redirect a write into git metadata. The agent's folder
// is opened afresh, so one its commands replaced is the one read, and it may be
// on the container's /tmp, which is a mount of its own.
func (self *harnessEnclaveFiles) open(name string, flags int) (*os.File, error) {
	if !self.belongsTo(self.role) || !fs.ValidPath(name) {
		return nil, fs.ErrPermission
	}
	held, err := harnessWorkspacePath(name)
	if err != nil || held != name {
		return nil, fs.ErrPermission
	}
	self.stateLock.Lock()
	folder := self.folder
	self.stateLock.Unlock()
	base := self.root
	if folder != "" {
		if base, err = enclaveContainerOpenAt(self.root, folder, unix.O_PATH|unix.O_DIRECTORY, 0, unix.RESOLVE_NO_SYMLINKS); err != nil {
			return nil, err
		}
		defer base.Close()
	}
	return enclaveContainerOpenAt(base, name, flags, 0, unix.RESOLVE_NO_XDEV|unix.RESOLVE_NO_SYMLINKS)
}

// Get metadata without opening a device or waiting for a pipe.
func (self *harnessEnclaveFiles) Stat(name string) (fs.FileInfo, error) {
	file, err := self.open(name, unix.O_PATH)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, fs.ErrPermission
	}
	return info, nil
}

// Names supplied by a directory entry are re-opened under the same
// root. Nothing calls DirEntry.Info using a host-relative name.
func (self *harnessEnclaveFiles) ReadDir(name string) ([]fs.DirEntry, error) {
	directory, err := self.open(name, unix.O_DIRECTORY|unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	kept := []fs.DirEntry{}
	for _, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 {
			continue
		}
		info, err := self.Stat(path.Join(name, entry.Name()))
		if err == nil {
			kept = append(kept, fs.FileInfoToDirEntry(info))
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, unix.EXDEV) && !errors.Is(err, unix.ELOOP) {
			return nil, err
		}
	}
	slices.SortFunc(kept, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return kept, nil
}

// Go's file-system interface for read-only traversal.
func (self *harnessEnclaveFiles) Open(name string) (fs.File, error) { return self.openFile(name) }

// Check the object type before opening it, then compare identities again
// and refuse an exchanged path. Procfs and device mounts never qualify.
func (self *harnessEnclaveFiles) openFile(name string) (*os.File, error) {
	expected, err := self.Stat(name)
	if err != nil {
		return nil, err
	}
	file, err := self.open(name, unix.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	if actual, err := file.Stat(); err != nil || !os.SameFile(actual, expected) {
		file.Close()
		return nil, ErrFileVersionChanged
	}
	return file, nil
}

// Make missing components through admitted directories only.
func (self *harnessEnclaveFiles) parent(name string) (*os.File, error) {
	parent, err := self.open(".", unix.O_DIRECTORY|unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	if path.Dir(name) == "." {
		return parent, nil
	}
	held := "."
	for component := range strings.SplitSeq(path.Dir(name), "/") {
		held = path.Join(held, component)
		child, err := self.open(held, unix.O_DIRECTORY|unix.O_RDONLY)
		if errors.Is(err, fs.ErrNotExist) {
			if self.folderMissing != nil {
				self.folderMissing(held)
			}
			child, err = self.makeFolder(parent, component)
			if errors.Is(err, fs.ErrExist) {
				// Somebody made it since the look: writes to two files run at
				// once (DESIGN-COMPUTE 34.6), also into one new folder. What
				// stands there is admitted as if it had been there before.
				child, err = self.open(held, unix.O_DIRECTORY|unix.O_RDONLY)
			}
		}
		parent.Close()
		if err != nil {
			return nil, err
		}
		parent = child
	}
	return parent, nil
}

// One new folder in an open one, fs.ErrExist where the name is taken. The
// daemon makes it as the mapped root, since a mapped layer takes a new file
// from no other owner (enclave_container_root_linux.go), and under a private
// temporary name until ownership and mode are established. Only an exclusive
// rename can install it.
func (self *harnessEnclaveFiles) makeFolder(parent *os.File, component string) (_ *os.File, returnErr error) {
	tmp := ".ur-save-" + NewId().String()
	fd := int(parent.Fd())
	if err := enclaveContainerAsRoot(self.uid, self.gid, func() error { return unix.Mkdirat(fd, tmp, 0o700) }); err != nil {
		return nil, err
	}
	defer func() {
		if returnErr != nil {
			unix.Unlinkat(fd, tmp, unix.AT_REMOVEDIR)
		}
	}()
	folder, err := enclaveContainerOpenAt(parent, tmp, unix.O_DIRECTORY|unix.O_RDONLY, 0, unix.RESOLVE_NO_XDEV|unix.RESOLVE_NO_SYMLINKS)
	if err != nil {
		return nil, err
	}
	defer func() {
		if returnErr != nil {
			folder.Close()
		}
	}()
	var st unix.Stat_t
	if err := unix.Fstat(int(folder.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Uid != self.uid || st.Mode&0o777 != 0o700 || st.Nlink > 2 {
		return nil, fs.ErrPermission
	}
	if err := folder.Chown(int(self.uid), int(self.gid)); err != nil {
		return nil, err
	}
	if err := unix.Renameat2(fd, tmp, fd, component, unix.RENAME_NOREPLACE); err != nil {
		return nil, err
	}
	return folder, nil
}

// The editor revalidates a previously read file immediately before the
// rename. No in-place mutation of a planted hard link is possible.
func (self *harnessEnclaveFiles) current(name string, expected []byte) error {
	if expected == nil {
		info, err := self.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !info.Mode().IsRegular() {
			return ErrFileVersionChanged
		}
		return nil
	}
	file, err := self.openFile(name)
	if err != nil {
		return ErrFileVersionChanged
	}
	defer file.Close()
	digest := sha256.New()
	size, err := io.Copy(digest, io.LimitReader(file, self.limit+1))
	if err != nil || size > self.limit || !bytes.Equal(digest.Sum(nil), expected) {
		return ErrFileVersionChanged
	}
	return nil
}

// Install a new inode through the pinned parent. No temporary name or
// new file has host credentials or an inherited owner chosen by the agent.
func (self *harnessEnclaveFiles) write(name string, data, expected []byte, createOnly bool) (fs.FileInfo, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil || held != name || held == "." || int64(len(data)) > self.limit || !self.belongsTo(self.role) {
		return nil, fs.ErrPermission
	}
	if err := self.service.check(self.service.ctx); err != nil {
		return nil, err
	}
	parent, err := self.parent(name)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	tmp := ".ur-save-" + NewId().String()
	var file *os.File
	if err := enclaveContainerAsRoot(self.uid, self.gid, func() (err error) {
		file, err = enclaveContainerOpenAt(parent, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600, unix.RESOLVE_NO_XDEV|unix.RESOLVE_NO_SYMLINKS)
		return err
	}); err != nil {
		return nil, err
	}
	defer file.Close()
	fd := int(parent.Fd())
	committed := false
	defer func() {
		if !committed {
			unix.Unlinkat(fd, tmp, 0)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return nil, err
	}
	if err := file.Chown(int(self.uid), int(self.gid)); err != nil {
		return nil, err
	}
	if err := file.Sync(); err != nil {
		return nil, err
	}
	if !self.belongsTo(self.role) {
		return nil, ErrHarnessContainerUnavailable
	}
	flags := uint(0)
	if createOnly {
		flags = unix.RENAME_NOREPLACE
	} else if err := self.current(name, expected); err != nil {
		return nil, err
	}
	if err := self.service.check(self.service.ctx); err != nil {
		return nil, err
	}
	if err := unix.Renameat2(fd, tmp, fd, path.Base(name), flags); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, ErrFileVersionChanged
		}
		return nil, err
	}
	committed = true
	if err := parent.Sync(); err != nil {
		return nil, err
	}
	info, err := self.Stat(name)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, ErrFileVersionChanged
	}
	return info, nil
}

// Take away one regular file through its pinned parent, as write puts one
// there. A folder, a link and a device are refused, and no folder on the way
// is made or removed.
func (self *harnessEnclaveFiles) remove(name string) error {
	held, err := harnessWorkspacePath(name)
	if err != nil || held != name || held == "." || !self.belongsTo(self.role) {
		return fs.ErrPermission
	}
	if err := self.service.check(self.service.ctx); err != nil {
		return err
	}
	parent, err := self.open(path.Dir(name), unix.O_DIRECTORY|unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := self.current(name, nil); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(parent.Fd()), path.Base(name), 0); err != nil {
		return err
	}
	return parent.Sync()
}
