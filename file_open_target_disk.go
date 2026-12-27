//go:build !js && !ios_extension && !sidecar_http

// The daemon alone resolves mounted folders. A person-visible path
// cannot open a host file that the names index does not already hold.
package sidecar

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// Bind the native resolver only on hosts that have local worktrees.
func init() { fileLocalOpen = fileFolderTarget }

// The longest registered prefix wins for nested folders.
func fileFolderTarget(sc *Sidecar, name string, settings *FileEditorSettings) (fileOpenTarget, error) {
	identity := sc.Identity()
	if identity == nil {
		return nil, errHarnessDesignNotAllowed
	}
	var selected *fileFolder
	for _, folder := range sc.folderSet().held(identity.SidecarId) {
		relative, inside := strings.CutPrefix(name, folder.root+"/")
		if !inside || !indexNameAllowed(relative) {
			continue
		}
		if selected == nil || len(folder.root) > len(selected.root) {
			selected = folder
		}
	}
	if selected == nil {
		return nil, errHarnessDesignNotAllowed
	}
	return &fileMountedTarget{sidecar: sc, folder: selected, settings: settings}, nil
}

// A file in an added folder or an attached host's session.
type fileMountedTarget struct {
	sidecar  *Sidecar
	folder   *fileFolder
	settings *FileEditorSettings
}

// The mount must still exist under this enrollment at the time of use.
func (self *fileMountedTarget) admitted() bool {
	registered, ready := self.mounted()
	return registered && ready
}

// Whether the mount still exists under this enrollment, and whether its last scan reached it.
func (self *fileMountedTarget) mounted() (registered, ready bool) {
	identity := self.sidecar.Identity()
	if identity == nil || identity.SidecarId != self.folder.deviceId {
		return false, false
	}
	registry := self.sidecar.folderSet()
	registry.stateLock.Lock()
	held := registry.folders[self.folder.root]
	registry.stateLock.Unlock()
	ready, _ = self.folder.coverage()
	return held == self.folder, ready
}

// A directory not yet indexed or a replaced root cannot be a target.
func (self *fileMountedTarget) open(name string) (*fileDiskTarget, string, error) {
	relative, ok := strings.CutPrefix(name, self.folder.root+"/")
	if !ok || !indexNameAllowed(relative) {
		return nil, "", fs.ErrPermission
	}
	if registered, ready := self.mounted(); !registered {
		return nil, "", fs.ErrPermission
	} else if !ready {
		return nil, "", errFileFolderUnscanned
	}
	root, err := os.OpenRoot(filepath.FromSlash(self.folder.root))
	if err != nil {
		return nil, "", ErrFileHostAway
	}
	target := &fileDiskTarget{root: root, settings: self.settings, writeLock: &self.folder.saveLock, allowed: func(path string, create bool) bool {
		if !self.admitted() || path != relative {
			return false
		}
		row := self.folder.names.snapshot().paths[relative]
		if create {
			return row == nil
		}
		if row == nil || row.file.Kind != "file" || row.info == nil {
			return false
		}
		info, err := root.Lstat(filepath.FromSlash(relative))
		return err == nil && os.SameFile(row.info, info)
	}}
	return target, relative, nil
}

// Return the hash and file id of the opened version together.
func (self *fileMountedTarget) read(ctx context.Context, name string) (*fileEditorVersion, error) {
	target, relative, err := self.open(name)
	if err != nil {
		return nil, err
	}
	defer target.root.Close()
	held := self.folder.names.snapshot().paths[relative]
	if held == nil || held.file.Kind != "file" {
		return nil, fs.ErrPermission
	}
	data, info, err := target.read(ctx, relative)
	if err != nil && (err != ErrFileEditorReadOnly || info == nil) {
		return nil, err
	}
	if !self.admitted() || !os.SameFile(held.info, info) {
		return nil, ErrFileVersionChanged
	}
	link := &protocol.FileLink{Kind: 7, Who: 1, Where: 3, SidecarId: self.folder.deviceId.Bytes(), FileId: held.file.FileId.Bytes(), Path: relative, Written: relative}
	opened := &fileEditorVersion{path: name, link: link, data: data, location: "This device", size: uint64(info.Size()), changedSeconds: info.ModTime().Unix()}
	if err == ErrFileEditorReadOnly {
		opened.viewOnly = "Can't be edited here yet"
		return opened, nil
	}
	sum := sha256.Sum256(data)
	link.Sha256 = sum[:]
	opened.token = fileVersionToken(link)
	return opened, nil
}

// Publish the new row before returning, including an explicitly created copy.
// The watcher cannot replace a newer tool write with an older scan.
func (self *fileMountedTarget) save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error) {
	target, relative, err := self.open(base.path)
	if err != nil {
		return nil, err
	}
	defer target.root.Close()
	var expected []byte
	if base.token != "" {
		live := self.folder.names.snapshot().paths[relative]
		if live == nil || base.link == nil || len(base.link.FileId) != len(Id{}) || Id(base.link.FileId) != live.file.FileId || base.link.Path != relative || base.token != fileVersionToken(base.link) {
			return nil, ErrFileVersionChanged
		}
		expected = base.link.Sha256
	}
	if err := target.save(ctx, relative, expected, content); err != nil {
		return nil, err
	}
	info, err := target.root.Lstat(filepath.FromSlash(relative))
	if err != nil || !self.admitted() || !info.Mode().IsRegular() {
		return nil, ErrFileVersionChanged
	}
	self.folder.names.publishFile(relative, content, info.ModTime(), info)
	return self.read(ctx, base.path)
}

// An editor may replace the inode. Check the directory and actual file
// through the pinned root before publishing its new identity.
func (self *fileMountedTarget) external(ctx context.Context, base *fileEditorVersion, finished bool) (*fileEditorVersion, error) {
	if !finished {
		return self.read(ctx, base.path)
	}
	target, relative, err := self.open(base.path)
	if err != nil {
		return nil, err
	}
	defer target.root.Close()
	target.allowed = func(name string, create bool) bool { return !create && relative == name && self.admitted() }
	content, info, err := target.read(ctx, relative)
	if err != nil {
		return nil, err
	}
	self.folder.names.publishFile(relative, content, info.ModTime(), info)
	return self.read(ctx, base.path)
}

// A native workspace also needs creation-only writes in the presence of
// a program running outside the mutation queue. Keep its normal quota.
func (self *fileWorkspaceTarget) write(ctx context.Context, base *fileEditorVersion, data []byte) error {
	workspace := self.agent.workspace
	if workspace.container != nil {
		var expected []byte
		if base.token != "" {
			expected = base.link.Sha256
			if len(expected) == 0 {
				return ErrFileVersionChanged
			}
		}
		return workspace.saveContainerFile(base.path, data, expected, base.token == "")
	}
	target := &fileDiskTarget{root: workspace.root, writeLock: &sync.Mutex{}, settings: self.settings, allowed: func(name string, create bool) bool {
		return name == base.path && self.check(ctx, name) == nil
	}}
	var expected []byte
	if base.token != "" {
		expected = base.link.Sha256
	}
	if err := workspace.replaceFile(base.path, int64(len(data)), func() error {
		return target.save(ctx, base.path, expected, data)
	}); err != nil {
		return err
	}
	info, err := target.root.Lstat(filepath.FromSlash(base.path))
	if err != nil || !info.Mode().IsRegular() {
		return ErrFileVersionChanged
	}
	workspace.names.publishFile(base.path, data, workspace.clock.Now(), info)
	return nil
}

// Rescan just this path when the terminal's editor returns. Whatever else
// that program wrote is counted before the workspace's next write.
func (self *fileWorkspaceTarget) external(ctx context.Context, base *fileEditorVersion, finished bool) (*fileEditorVersion, error) {
	if err := self.check(ctx, base.path); err != nil {
		return nil, err
	}
	workspace := self.agent.workspace
	if finished {
		workspace.wroteBehind()
		if err := workspace.rescanNames(base.path); err != nil {
			return nil, err
		}
	}
	return self.read(ctx, base.path)
}

// A folder stays when a session ends as its repositories say (harnessFolderUnsaved), whatever the person has a copy of.
func (self *fileWorkspaceTarget) handedOut(name string, data []byte) {}
