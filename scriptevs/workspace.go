package scriptevs

import (
	"context"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
)

// An agent's workspace as the /tmp of its scripts: the folder on the disk, but for what git keeps there, and without the
// working copies of /evs, which are in it under a name that no script has. Each is judged by where a name's links lead. Safe
// for concurrent use.
type workspaceFiles struct {
	*bash.LocalFiles
	workspace *sidecar.HarnessScriptWorkspace
}

var _ bash.DiskFiles = (*workspaceFiles)(nil)

func openWorkspaceFiles(workspace *sidecar.HarnessScriptWorkspace) (*workspaceFiles, error) {
	files, err := bash.NewLocalFiles(workspace.Directory)
	if err != nil {
		return nil, err
	}
	return &workspaceFiles{LocalFiles: files, workspace: workspace}, nil
}

// The entry that name is, without its first slash: the links on the way followed, and the last one not.
func (self *workspaceFiles) entry(ctx context.Context, name string) string {
	name = strings.TrimPrefix(name, "/")
	return path.Join(self.landed(ctx, path.Dir(name)), path.Base(name))
}

// The file that name leads to.
func (self *workspaceFiles) landed(ctx context.Context, name string) string {
	return self.workspace.Landed(strings.TrimPrefix(name, "/"), func(name string) (string, error) { return self.LocalFiles.Readlink(ctx, "/"+name) })
}

// Makes a change of the files that where names, unless one is git's: act runs while their links stay as they were looked at.
func (self *workspaceFiles) change(ctx context.Context, where func() []string, act func() error) error {
	return self.changeBut(ctx, where, func(string) bool { return false }, act)
}

// As change, but for git's files that isFree lets go.
func (self *workspaceFiles) changeBut(ctx context.Context, where func() []string, isFree func(held string) bool, act func() error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		held := where()
		for _, name := range held {
			if self.workspace.IsCopies(name) {
				return &bash.Refusal{Text: "that name is taken"}
			}
			if self.workspace.IsGit(name) && !isFree(name) {
				return &bash.Refusal{Text: "only git changes its own files"}
			}
			self.workspace.Changing(name)
		}
		isTurned := false
		err := self.workspace.HoldLinks(func() error {
			if isTurned = !slices.Equal(where(), held); isTurned {
				return nil
			}
			return act()
		})
		if !isTurned {
			return err
		}
	}
}

// Reads what where names, which isn't there for a script where it is of the working copies.
func (self *workspaceFiles) look(where func() string, act func() error) error {
	return self.workspace.HoldLinks(func() error {
		if self.workspace.IsCopies(where()) {
			return fs.ErrNotExist
		}
		return act()
	})
}

func (self *workspaceFiles) Stat(ctx context.Context, name string) (info fs.FileInfo, err error) {
	err = self.look(func() string { return self.landed(ctx, name) }, func() (err error) {
		info, err = self.LocalFiles.Stat(ctx, name)
		return err
	})
	return info, err
}

func (self *workspaceFiles) Lstat(ctx context.Context, name string) (info fs.FileInfo, err error) {
	err = self.look(func() string { return self.entry(ctx, name) }, func() (err error) {
		info, err = self.LocalFiles.Lstat(ctx, name)
		return err
	})
	return info, err
}

func (self *workspaceFiles) Open(ctx context.Context, name string, flag int) (bash.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) == 0 {
		var file bash.File
		err := self.look(func() string { return self.landed(ctx, name) }, func() (err error) {
			file, err = self.LocalFiles.Open(ctx, name, flag)
			return err
		})
		return file, err
	}
	opened := &workspaceFile{workspace: self.workspace}
	err := self.change(ctx, func() []string { return []string{self.landed(ctx, name)} }, func() (err error) {
		opened.File, err = self.LocalFiles.Open(ctx, name, flag)
		return err
	})
	if err != nil {
		return nil, err
	}
	return opened, nil
}

// A clone's .git comes last, and the mark on what it brought last of all, so that rm -r reaches them once the rest is gone.
func (self *workspaceFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	folder := ""
	err := self.look(func() string { folder = self.landed(ctx, name); return folder }, func() (err error) {
		entries, err = self.LocalFiles.ReadDir(ctx, name)
		return err
	})
	entries = slices.DeleteFunc(entries, func(entry fs.DirEntry) bool { return self.workspace.IsCopies(path.Join(folder, entry.Name())) })
	slices.SortStableFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int {
		return self.last(name, a.Name()) - self.last(name, b.Name())
	})
	return entries, err
}

func (self *workspaceFiles) last(folder string, entry string) int {
	name := strings.TrimPrefix(path.Join(folder, entry), "/")
	if self.workspace.IsGit(entry) || self.workspace.HoldsMark(name) {
		return 1
	}
	return 0
}

// Git's files go with their clone: once nothing else is left in its folder.
func (self *workspaceFiles) Remove(ctx context.Context, name string) error {
	return self.changeBut(ctx, func() []string { return []string{self.entry(ctx, name)} }, func(held string) bool { return self.isLeft(ctx, held) },
		func() error { return self.LocalFiles.Remove(ctx, name) })
}

// Whether git's file name may go: its clone's folder holds nothing but .git, and the mark, if it is that, is the last there.
func (self *workspaceFiles) isLeft(ctx context.Context, name string) bool {
	parts := strings.Split(name, "/")
	at := slices.IndexFunc(parts, self.workspace.IsGit)
	alone := func(folder string) bool {
		entries, err := self.LocalFiles.ReadDir(ctx, "/"+folder)
		return err == nil && len(entries) == 1
	}
	if at <= 0 || !alone(path.Join(parts[:at]...)) {
		return false
	}
	if !self.workspace.HoldsMark(name) {
		return true
	}
	// the mark's folder, and the mark in it, go once each folder above holds nothing beside
	for ; at < len(parts)-1; at += 1 {
		if !alone(path.Join(parts[:at+1]...)) {
			return false
		}
	}
	return true
}

func (self *workspaceFiles) Mkdir(ctx context.Context, name string) error {
	return self.change(ctx, func() []string { return []string{self.entry(ctx, name)} }, func() error { return self.LocalFiles.Mkdir(ctx, name) })
}

func (self *workspaceFiles) Rename(ctx context.Context, from string, to string) error {
	return self.change(ctx, func() []string { return []string{self.entry(ctx, from), self.entry(ctx, to)} },
		func() error { return self.LocalFiles.Rename(ctx, from, to) })
}

func (self *workspaceFiles) Symlink(ctx context.Context, target string, name string) error {
	return self.change(ctx, func() []string { return []string{self.entry(ctx, name)} }, func() error { return self.LocalFiles.Symlink(ctx, target, name) })
}

func (self *workspaceFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	return self.change(ctx, func() []string { return []string{self.landed(ctx, name)} }, func() error { return self.LocalFiles.SetTime(ctx, name, changed) })
}

func (self *workspaceFiles) SetMode(ctx context.Context, name string, mode fs.FileMode) error {
	return self.change(ctx, func() []string { return []string{self.landed(ctx, name)} }, func() error { return self.LocalFiles.SetMode(ctx, name, mode) })
}

// Two names of one file, so neither may be git's: what is written by the one is in the other. A link is followed for the
// check, since not every system gives the link itself its second name.
func (self *workspaceFiles) Link(ctx context.Context, from string, to string) error {
	return self.change(ctx, func() []string { return []string{self.landed(ctx, from), self.entry(ctx, to)} },
		func() error { return self.LocalFiles.Link(ctx, from, to) })
}

func (self *workspaceFiles) SetLinkTime(ctx context.Context, name string, changed time.Time) error {
	return self.change(ctx, func() []string { return []string{self.entry(ctx, name)} }, func() error { return self.LocalFiles.SetLinkTime(ctx, name, changed) })
}

// An open file whose bytes count against the workspace's limit before they are written.
type workspaceFile struct {
	bash.File
	workspace *sidecar.HarnessScriptWorkspace
}

func (self *workspaceFile) Write(data []byte) (int, error) {
	if err := self.workspace.Reserve(int64(len(data))); err != nil {
		return 0, &bash.Refusal{Text: "your workspace is full"}
	}
	return self.File.Write(data)
}
