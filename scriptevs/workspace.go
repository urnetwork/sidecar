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
// working copies of /evs, which are in it under a name that no script has. The shell gives each name with its links
// followed, so a link into .git is no way round.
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

// Why name can't be changed, nil where it can.
func (self *workspaceFiles) change(name string) error {
	name = strings.TrimPrefix(name, "/")
	if self.workspace.IsCopies(name) {
		return &bash.Refusal{Text: "that name is taken"}
	}
	if self.workspace.IsGit(name) {
		return &bash.Refusal{Text: "only git changes its own files"}
	}
	self.workspace.Changing(name)
	return nil
}

func (self *workspaceFiles) isAway(name string) bool {
	return self.workspace.IsCopies(strings.TrimPrefix(name, "/"))
}

func (self *workspaceFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if self.isAway(name) {
		return nil, fs.ErrNotExist
	}
	return self.LocalFiles.Stat(ctx, name)
}

func (self *workspaceFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	if self.isAway(name) {
		return nil, fs.ErrNotExist
	}
	return self.LocalFiles.Lstat(ctx, name)
}

func (self *workspaceFiles) Open(ctx context.Context, name string, flag int) (bash.File, error) {
	if self.isAway(name) && flag&os.O_CREATE == 0 {
		return nil, fs.ErrNotExist
	}
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) == 0 {
		return self.LocalFiles.Open(ctx, name, flag)
	}
	if err := self.change(name); err != nil {
		return nil, err
	}
	file, err := self.LocalFiles.Open(ctx, name, flag)
	if err != nil {
		return nil, err
	}
	return &workspaceFile{File: file, workspace: self.workspace}, nil
}

// A clone's .git comes last, and the mark on what it brought last of all, so that rm -r reaches them once the rest is gone.
func (self *workspaceFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if self.isAway(name) {
		return nil, fs.ErrNotExist
	}
	entries, err := self.LocalFiles.ReadDir(ctx, name)
	entries = slices.DeleteFunc(entries, func(entry fs.DirEntry) bool { return self.isAway(path.Join(name, entry.Name())) })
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
	if refusal := self.change(name); refusal != nil {
		if self.isAway(name) || !self.isLeft(ctx, strings.TrimPrefix(name, "/")) {
			return refusal
		}
		self.workspace.Changing(strings.TrimPrefix(name, "/"))
	}
	return self.LocalFiles.Remove(ctx, name)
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
	if err := self.change(name); err != nil {
		return err
	}
	return self.LocalFiles.Mkdir(ctx, name)
}

func (self *workspaceFiles) Rename(ctx context.Context, from string, to string) error {
	for _, name := range []string{from, to} {
		if err := self.change(name); err != nil {
			return err
		}
	}
	return self.LocalFiles.Rename(ctx, from, to)
}

func (self *workspaceFiles) Symlink(ctx context.Context, target string, name string) error {
	if err := self.change(name); err != nil {
		return err
	}
	return self.LocalFiles.Symlink(ctx, target, name)
}

func (self *workspaceFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	if err := self.change(name); err != nil {
		return err
	}
	return self.LocalFiles.SetTime(ctx, name, changed)
}

func (self *workspaceFiles) SetMode(ctx context.Context, name string, mode fs.FileMode) error {
	if err := self.change(name); err != nil {
		return err
	}
	return self.LocalFiles.SetMode(ctx, name, mode)
}

// Two names of one file, so neither may be git's: what is written by the one is in the other.
func (self *workspaceFiles) Link(ctx context.Context, from string, to string) error {
	for _, name := range []string{from, to} {
		if err := self.change(name); err != nil {
			return err
		}
	}
	return self.LocalFiles.Link(ctx, from, to)
}

func (self *workspaceFiles) SetLinkTime(ctx context.Context, name string, changed time.Time) error {
	if err := self.change(name); err != nil {
		return err
	}
	return self.LocalFiles.SetLinkTime(ctx, name, changed)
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
