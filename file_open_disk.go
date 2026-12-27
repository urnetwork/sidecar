//go:build !js && !ios_extension && !sidecar_http

// Files already present in an attached worktree or the Harness's local
// workspace. Every open uses a pinned root, never a path from a link alone.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// The root was admitted by the host, and each target by its names index.
// A save rechecks the authorization and base hash just before replacing.
type fileDiskTarget struct {
	root      *os.Root
	settings  *FileEditorSettings
	writeLock *sync.Mutex
	allowed   func(name string, create bool) bool
	// Names the staged file without replacing one. Nil is the root's own hard link.
	link func(staged, target string) error
}

// Validate every component at the time of use. A symlink into the same
// tree still cannot alias an unadmitted file. os.Root enforces confinement
// if an intermediate path is exchanged during this check.
func (self *fileDiskTarget) check(name string, create bool) (fs.FileInfo, error) {
	if !indexNameAllowed(name) || strings.ContainsAny(name, "\\:") || !self.allowed(name, create) {
		return nil, fs.ErrPermission
	}
	held := "."
	for part := range strings.SplitSeq(name, "/") {
		held = path.Join(held, part)
		info, err := self.root.Lstat(filepath.FromSlash(held))
		if create && held == name {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, ErrFileVersionChanged
		}
		if err != nil || held != name && !info.IsDir() || held == name && !info.Mode().IsRegular() {
			return nil, fs.ErrPermission
		}
		if held == name {
			return info, nil
		}
	}
	return nil, fs.ErrPermission
}

// Refuse truncation, growth or a replacement during a read.
func (self *fileDiskTarget) read(ctx context.Context, name string) ([]byte, fs.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	info, err := self.check(name, false)
	if err != nil {
		return nil, nil, err
	}
	if info.Size() > int64(self.settings.ReadByteCount) {
		return nil, info, ErrFileEditorReadOnly
	}
	f, err := self.root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, nil, fs.ErrPermission
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, nil, ErrFileVersionChanged
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(self.settings.ReadByteCount)+1))
	if err != nil {
		return nil, nil, fs.ErrPermission
	}
	live, err := self.check(name, false)
	if err != nil || !os.SameFile(live, opened) || !live.ModTime().Equal(opened.ModTime()) || live.Size() != int64(len(data)) || len(data) > self.settings.ReadByteCount {
		return nil, nil, ErrFileVersionChanged
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return data, live, nil
}

// Check creation or the previous version's exact bytes. A racing editor
// that wrote a different byte must see a conflict.
func (self *fileDiskTarget) compare(ctx context.Context, name string, expected []byte) (fs.FileInfo, error) {
	if expected == nil {
		return self.check(name, true)
	}
	content, info, err := self.read(ctx, name)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(content)
	if !bytes.Equal(sum[:], expected) {
		return nil, ErrFileVersionChanged
	}
	return info, nil
}

// A private sibling keeps the original folder and file system. Creation
// uses a non-replacing hard link. Ordinary saves atomically rename the
// staged file. Neither leaves a half-written version at the target path.
func (self *fileDiskTarget) save(ctx context.Context, name string, expected, data []byte) error {
	if len(data) > self.settings.EditByteCount || fileEditorDecode(data, self.settings).reason != "" {
		return ErrFileEditorReadOnly
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	before, err := self.compare(ctx, name, expected)
	if err != nil {
		return err
	}
	suffix := newFileIdentity()
	tmp := filepath.FromSlash(path.Join(path.Dir(name), ".ur-save-"+hex.EncodeToString(suffix[:])))
	opened, err := self.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fs.ErrPermission
	}
	defer self.root.Remove(tmp)
	if _, err := opened.Write(data); err != nil {
		opened.Close()
		return fs.ErrPermission
	}
	if before != nil {
		if err := opened.Chmod(before.Mode().Perm()); err != nil {
			opened.Close()
			return fs.ErrPermission
		}
	}
	if err := opened.Sync(); err != nil {
		opened.Close()
		return fs.ErrPermission
	}
	staged, err := opened.Stat()
	if closeErr := opened.Close(); err != nil || closeErr != nil {
		return fs.ErrPermission
	}
	now, err := self.compare(ctx, name, expected)
	if err != nil {
		return err
	}
	if before != nil && !os.SameFile(now, before) {
		return ErrFileVersionChanged
	}
	current, err := self.root.Lstat(tmp)
	if err != nil || !os.SameFile(current, staged) {
		return ErrFileVersionChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	target := filepath.FromSlash(name)
	if expected == nil {
		link := self.root.Link
		if self.link != nil {
			link = self.link
		}
		err := link(tmp, target)
		if err == nil {
			return nil
		}
		if errors.Is(err, fs.ErrExist) {
			return ErrFileVersionChanged
		}
		return self.create(target, data)
	} else if err := self.root.Rename(tmp, target); err != nil {
		return fs.ErrPermission
	}
	return nil
}

// Writes a new file in place, for a file system without hard links, as a memory stick's often is. It never replaces
// one, and a write that fails leaves none.
func (self *fileDiskTarget) create(target string, data []byte) error {
	file, err := self.root.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, fs.ErrExist) {
		return ErrFileVersionChanged
	}
	if err != nil {
		return fs.ErrPermission
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = self.root.Remove(target)
		return fs.ErrPermission
	}
	return nil
}
