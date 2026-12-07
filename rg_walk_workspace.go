//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The workspace leg of the bundled rg's walk. It uses the Harness's rooted workspace authority and path rules.
// Each child directory is held through its visit. Only regular-file descriptors with the checked identity are read.

package sidecar

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// Directory open probes use the same no-follow native descriptor support as link resolution.
const rgWalkWorkspaceDirectoryProbeSupported = rgWalkWorkspaceLinksSupported

// Offers files from the active Harness workspace. User operands are authorized before opening their components.
func rgWalkWorkspace(ctx context.Context, workspace *harnessWorkspace, paths []string, options rgWalkOptions, settings rgWalkSettings, visitFile func(rgWalkFile) bool, visitIssue func(rgWalkIssue) bool) (rgWalkResult, error) {
	root, err := rgWalkWorkspaceRoot(ctx, workspace, options, settings, 0 < len(paths))
	if err != nil {
		return rgWalkResult{}, err
	}
	defer root.close()
	operands := make([]rgWalkOperand, 0, len(paths))
	for _, name := range paths {
		operands = append(operands, rgWalkWorkspaceOperand(name))
	}
	return rgWalk(ctx, root, operands, options, settings, visitFile, visitIssue)
}

// Keeps the logical display and the rooted workspace spelling together.
func rgWalkWorkspaceOperand(name string) rgWalkOperand {
	held, err := harnessWorkspacePath(name)
	display := strings.ReplaceAll(name, "\\", "/")
	if name == "" {
		err = fs.ErrNotExist
	}
	return rgWalkOperand{
		path: held, display: display, err: err,
		directoryOnly: strings.HasSuffix(display, "/") || strings.HasSuffix(display, "/."),
	}
}

// Borrows the workspace root, or opens the descriptor-based provider when requested.
func rgWalkWorkspaceRoot(ctx context.Context, workspace *harnessWorkspace, options rgWalkOptions, settings rgWalkSettings, explicit bool) (rgWalkDirectory, error) {
	if workspace == nil {
		return nil, errors.New("rg: no workspace is available")
	}
	if err := workspace.usable(); err != nil {
		return nil, err
	}
	if options.LinkMode > rgWalkLinksAll {
		return nil, errRgWalkLinksUnsupported
	}
	probeDirectories := options.probesDirectoryOperands(explicit)
	if probeDirectories && !rgWalkWorkspaceDirectoryProbeSupported {
		return nil, errRgWalkDirectoryProbeUnsupported
	}
	if options.LinkMode != rgWalkLinksNone || probeDirectories {
		return newRgWalkWorkspaceLinkRoot(ctx, workspace, settings.MaxDirectoryDepth)
	}
	return &rgWalkWorkspaceDirectory{workspace: workspace, root: workspace.root}, nil
}

// Holds a directory beneath the workspace. The caller closes each owned child after its visit.
type rgWalkWorkspaceDirectory struct {
	workspace *harnessWorkspace
	root      *os.Root
	ownsRoot  bool
}

// Checks the search and workspace lifetimes before filesystem work.
func (self *rgWalkWorkspaceDirectory) usable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return self.workspace.usable()
}

// Checks whether two live rooted handles name the same admitted workspace directory.
func (self *rgWalkWorkspaceDirectory) sameIgnoreParent(ctx context.Context, other rgWalkDirectory) bool {
	previous, ok := other.(*rgWalkWorkspaceDirectory)
	if !ok || self.workspace != previous.workspace || self.usable(ctx) != nil {
		return false
	}
	if self.root == previous.root {
		return true
	}
	currentInfo, err := self.root.Stat(".")
	if err != nil {
		return false
	}
	previousInfo, err := previous.root.Stat(".")
	return err == nil && os.SameFile(currentInfo, previousInfo) && self.usable(ctx) == nil
}

// Determines an explicit entry's type using its own metadata.
func (self *rgWalkWorkspaceDirectory) entry(ctx context.Context, name string) (rgWalkEntry, error) {
	if err := self.usable(ctx); err != nil {
		return rgWalkEntry{}, err
	}
	info, err := self.root.Lstat(name)
	if err != nil {
		return rgWalkEntry{}, harnessWorkspaceError(err)
	}
	return rgWalkEntry{name: name, mode: info.Mode()}, nil
}

// Reads at most the directory's admitted entries and probes for exhaustion once at the limit.
func (self *rgWalkWorkspaceDirectory) entries(ctx context.Context, limit int) ([]rgWalkEntry, error) {
	if err := self.usable(ctx); err != nil {
		return nil, err
	}
	file, err := self.root.Open(".")
	if err != nil {
		return nil, harnessWorkspaceError(err)
	}
	defer file.Close()
	var entries []rgWalkEntry
	for {
		if err := self.usable(ctx); err != nil {
			return nil, err
		}
		requested := max(1, min(limit-len(entries), 128))
		read, err := file.ReadDir(requested)
		if len(read) > limit-len(entries) {
			return nil, errRgWalkDirectoryLimit
		}
		for _, entry := range read {
			name, mode := entry.Name(), entry.Type()
			if held, err := harnessWorkspacePath("./" + name); err != nil || held != name {
				mode = fs.ModeIrregular
			}
			entries = append(entries, rgWalkEntry{name: name, mode: mode})
		}
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, harnessWorkspaceError(err)
		}
	}
}

// Anchors a child directory at its original identity before visiting any of its contents.
func (self *rgWalkWorkspaceDirectory) openDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	if err := self.usable(ctx); err != nil {
		return nil, err
	}
	before, err := self.root.Lstat(entry.name)
	if err != nil {
		return nil, harnessWorkspaceError(err)
	}
	if before.Mode().Type() != fs.ModeDir {
		return nil, errRgWalkChanged
	}
	// Resolving the name as a directory component also refuses special files during the open.
	held, err := self.root.OpenRoot(entry.name + "/.")
	if err != nil {
		return nil, harnessWorkspaceError(err)
	}
	opened, err := held.Stat(".")
	if err == nil {
		err = self.verifyOpen(entry.name, before, opened)
	}
	if err != nil {
		held.Close()
		return nil, harnessWorkspaceError(err)
	}
	return &rgWalkWorkspaceDirectory{workspace: self.workspace, root: held, ownsRoot: true}, nil
}

// Verifies the open descriptor and the current entry against the checked identity and type.
func (self *rgWalkWorkspaceDirectory) verifyOpen(name string, before fs.FileInfo, opened fs.FileInfo) error {
	after, err := self.root.Lstat(name)
	if err != nil {
		return err
	}
	if before.Mode().Type() != opened.Mode().Type() || before.Mode().Type() != after.Mode().Type() ||
		!os.SameFile(before, opened) || !os.SameFile(before, after) {
		return errRgWalkChanged
	}
	return nil
}

// Reads a regular file within the requested buffer limit and the workspace's own capacity.
// The delivery check withholds accumulated bytes if the workspace closes during the read.
func (self *rgWalkWorkspaceDirectory) readFile(ctx context.Context, name string, limit int64) (content []byte, err error) {
	if err := self.usable(ctx); err != nil {
		return nil, err
	}
	defer func() {
		if lifetimeErr := self.usable(ctx); lifetimeErr != nil {
			content, err = nil, lifetimeErr
		}
	}()
	limit = min(limit, self.workspace.CapByteCount())
	if limit < 0 {
		return nil, errRgWalkReadLimit
	}
	before, err := self.regularFileInfo(name)
	if err != nil {
		return nil, err
	}
	if before.Size() > limit {
		return nil, errRgWalkReadLimit
	}
	file, opened, err := self.openRegularFile(name, before)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return rgWalkWorkspaceReadHeldFile(ctx, file, opened, limit)
}

// Checks whether a leased file opens without applying a body limit or reading bytes.
func (self *rgWalkWorkspaceDirectory) probeEntry(ctx context.Context, entry rgWalkEntry) error {
	if err := self.usable(ctx); err != nil {
		return err
	}
	before, err := self.regularFileInfo(entry.name)
	if err != nil {
		return err
	}
	file, _, err := self.openRegularFile(entry.name, before)
	if err != nil {
		return err
	}
	defer file.Close()
	return self.usable(ctx)
}

// Obtains the metadata of an authorized regular file without following the final name.
func (self *rgWalkWorkspaceDirectory) regularFileInfo(name string) (fs.FileInfo, error) {
	before, err := self.root.Lstat(name)
	if err != nil {
		return nil, harnessWorkspaceError(err)
	}
	if !before.Mode().IsRegular() {
		return nil, errRgWalkIrregular
	}
	return before, nil
}

// Opens the file under its held directory and checks its original identity.
func (self *rgWalkWorkspaceDirectory) openRegularFile(name string, before fs.FileInfo) (*os.File, fs.FileInfo, error) {
	// A racing replacement by a pipe cannot block the open.
	file, err := self.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, harnessWorkspaceError(err)
	}
	opened, err := file.Stat()
	if err == nil {
		err = self.verifyOpen(name, before, opened)
	}
	if err != nil {
		file.Close()
		return nil, nil, harnessWorkspaceError(err)
	}
	return file, opened, nil
}

// Reads the admitted body and verifies the held file stayed at its accepted size and version.
func rgWalkWorkspaceReadHeldFile(ctx context.Context, file *os.File, opened fs.FileInfo, limit int64) ([]byte, error) {
	if opened.Size() > limit {
		return nil, errRgWalkReadLimit
	}
	content, err := io.ReadAll(io.LimitReader(rgWalkWorkspaceReader{ctx: ctx, file: file}, limit))
	if err != nil {
		return content, harnessWorkspaceError(err)
	}
	ending, err := file.Stat()
	if err != nil {
		return content, harnessWorkspaceError(err)
	}
	if ending.Size() > limit {
		return content, errRgWalkReadLimit
	}
	if ending.Size() != int64(len(content)) || !ending.ModTime().Equal(opened.ModTime()) {
		return content, errRgWalkChanged
	}
	return content, nil
}

// Tests the repository marker from its type alone.
func (self *rgWalkWorkspaceDirectory) gitRoot() bool {
	if self.workspace.usable() != nil {
		return false
	}
	info, err := self.root.Lstat(".git")
	return err == nil && (info.Mode().Type() == fs.ModeDir || info.Mode().IsRegular())
}

// Releases an owned subdirectory handle. The workspace releases its own root.
func (self *rgWalkWorkspaceDirectory) close() {
	if self.ownsRoot {
		self.root.Close()
	}
}

// Checks cancellation between reads of a held regular file.
type rgWalkWorkspaceReader struct {
	ctx  context.Context
	file *os.File
}

// Reads another part of the file while the search is active.
func (self rgWalkWorkspaceReader) Read(buffer []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.file.Read(buffer)
}
