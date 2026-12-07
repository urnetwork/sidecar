//go:build (darwin || linux) && !ios_extension && !sidecar_http && !js

// Resolves workspace links one component at a time using held directory descriptors.
// Native opens after acquiring "." always use no-follow flags.

package sidecar

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const rgWalkWorkspaceLinksSupported = true

// Owns the workspace lease and bounds the directory descriptors held across a search.
type rgWalkWorkspaceLinkSource struct {
	workspace         *harnessWorkspace
	maxDepth          int
	maxDirectoryCount int
	directoryCount    int
}

// The parent handle and entry identity that authorized one opened directory.
type rgWalkWorkspaceLinkFrame struct {
	file       *os.File
	parent     *rgWalkWorkspaceLinkFrame
	entry      rgWalkEntry
	depth      int
	searchOnly bool
}

// Records the link itself as well as the target spelling used by its resolver.
type rgWalkWorkspaceLinkPin struct {
	parent *rgWalkWorkspaceLinkFrame
	entry  rgWalkEntry
	target string
}

// A directory held by a walk. Resolved entries may borrow a parent until their release.
type rgWalkWorkspaceLinkDirectory struct {
	source      *rgWalkWorkspaceLinkSource
	frame       *rgWalkWorkspaceLinkFrame
	pins        []rgWalkWorkspaceLinkPin
	routeFrames []*rgWalkWorkspaceLinkFrame
}

// Acquires the existing workspace authority by opening only its "." entry.
func newRgWalkWorkspaceLinkRoot(ctx context.Context, workspace *harnessWorkspace, maxDepth int) (rgWalkLinkDirectory, error) {
	if maxDepth < 0 {
		return nil, errRgWalkLinkDepth
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := workspace.root.Open(".")
	if err != nil {
		if lifetimeErr := workspace.usable(); lifetimeErr != nil {
			return nil, lifetimeErr
		}
		return nil, harnessWorkspaceError(err)
	}
	entry, err := rgWalkWorkspaceLinkOpenedEntry(file, ".")
	if err == nil && entry.mode.Type() != fs.ModeDir {
		err = errRgWalkChanged
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	// Hold the search branch and the intermediate frames of a link target.
	maxDirectoryCount := math.MaxInt
	if maxDepth <= (math.MaxInt-1)/2 {
		maxDirectoryCount = maxDepth*2 + 1
	}
	source := &rgWalkWorkspaceLinkSource{workspace: workspace, maxDepth: maxDepth, maxDirectoryCount: maxDirectoryCount, directoryCount: 1}
	root := &rgWalkWorkspaceLinkDirectory{source: source, frame: &rgWalkWorkspaceLinkFrame{file: file, entry: entry}}
	if err := root.usable(ctx); err != nil {
		root.close()
		return nil, err
	}
	return root, nil
}

// The held workspace accepts only the same component spellings as the file tools.
func rgWalkWorkspaceLinkComponent(name string) bool {
	if strings.ContainsAny(name, "/\\") {
		return false
	}
	held, err := harnessWorkspacePath("./" + name)
	return err == nil && held == name
}

// Reads one name's own metadata from its held parent, with no final symlink resolution.
func rgWalkWorkspaceLinkStat(parent *os.File, name string) (rgWalkEntry, int64, error) {
	if name != ".git" && !rgWalkWorkspaceLinkComponent(name) {
		return rgWalkEntry{}, 0, ErrHarnessWorkspacePath
	}
	var stat unix.Stat_t
	for {
		err := unix.Fstatat(int(parent.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return rgWalkEntry{}, 0, err
		}
		break
	}
	mode := fs.ModeIrregular
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode = fs.ModeDir
	case unix.S_IFREG:
		mode = 0
	case unix.S_IFLNK:
		mode = fs.ModeSymlink
	}
	return rgWalkEntry{
		name: name, mode: mode,
		identity: rgWalkEntryIdentity{volumeId: uint64(stat.Dev), fileId: uint64(stat.Ino)},
	}, stat.Size, nil
}

// Reads the identity of a descriptor acquired with a no-follow open.
func rgWalkWorkspaceLinkOpenedEntry(file *os.File, name string) (rgWalkEntry, error) {
	info, err := file.Stat()
	if err != nil {
		return rgWalkEntry{}, harnessWorkspaceError(err)
	}
	return rgWalkWorkspaceLinkInfoEntry(info, name)
}

// Uses the identity fields shared by the native fstat and fstatat results.
func rgWalkWorkspaceLinkInfoEntry(info fs.FileInfo, name string) (rgWalkEntry, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return rgWalkEntry{}, errRgWalkChanged
	}
	return rgWalkEntry{
		name: name, mode: info.Mode().Type(),
		identity: rgWalkEntryIdentity{volumeId: uint64(stat.Dev), fileId: uint64(stat.Ino)},
	}, nil
}

// Opens an admitted single component beneath a held descriptor. The kernel refuses any symlink.
func rgWalkWorkspaceLinkOpenAt(parent *os.File, name string, flags int) (*os.File, error) {
	if !rgWalkWorkspaceLinkComponent(name) {
		return nil, ErrHarnessWorkspacePath
	}
	for {
		fd, err := unix.Openat(int(parent.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), name), nil
	}
}

// Reads the link spelling itself without opening its target.
func rgWalkWorkspaceLinkReadlink(parent *os.File, name string) (string, error) {
	if !rgWalkWorkspaceLinkComponent(name) {
		return "", ErrHarnessWorkspacePath
	}
	var data [4096]byte
	for {
		count, err := unix.Readlinkat(int(parent.Fd()), name, data[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", err
		}
		if count == len(data) {
			return "", syscall.ENAMETOOLONG
		}
		return string(data[:count]), nil
	}
}

// Checks that the admitted name still refers to the same object and type.
func rgWalkWorkspaceLinkCheck(parent *os.File, entry rgWalkEntry) (int64, error) {
	current, size, err := rgWalkWorkspaceLinkStat(parent, entry.name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && current != entry {
		return 0, errRgWalkChanged
	}
	return size, err
}

// Rechecks the physical route to the workspace anchor without walking host parents.
func rgWalkWorkspaceLinkCheckFrame(frame *rgWalkWorkspaceLinkFrame) error {
	if frame.searchOnly {
		if err := rgWalkWorkspaceLinkVerifySearchAccess(frame); err != nil {
			return err
		}
	}
	for ; frame.parent != nil; frame = frame.parent {
		if frame.parent.searchOnly {
			if err := rgWalkWorkspaceLinkVerifySearchAccess(frame.parent); err != nil {
				return err
			}
		}
		if _, err := rgWalkWorkspaceLinkCheck(frame.parent.file, frame.entry); err != nil {
			return err
		}
	}
	return nil
}

// A ".." step requires search permission on the directory it leaves.
// Use its held descriptor to check "." and never open a host parent.
func rgWalkWorkspaceLinkCheckParentStep(frame *rgWalkWorkspaceLinkFrame) error {
	if err := rgWalkWorkspaceLinkCheckFrame(frame); err != nil {
		return err
	}
	dot := frame.entry
	dot.name = "."
	_, err := rgWalkWorkspaceLinkCheck(frame.file, dot)
	return err
}

// Verifies the workspace lifetime, physical directory route and aliases leading to it.
func (self *rgWalkWorkspaceLinkDirectory) usable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.source.workspace.usable(); err != nil {
		return err
	}
	if err := rgWalkWorkspaceLinkCheckFrame(self.frame); err != nil {
		return err
	}
	for _, frame := range self.routeFrames {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := rgWalkWorkspaceLinkCheckParentStep(frame); err != nil {
			return err
		}
	}
	for _, pin := range self.pins {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := rgWalkWorkspaceLinkCheckFrame(pin.parent); err != nil {
			return err
		}
		if _, err := rgWalkWorkspaceLinkCheck(pin.parent.file, pin.entry); err != nil {
			return err
		}
		if target, err := rgWalkWorkspaceLinkReadlink(pin.parent.file, pin.entry.name); err != nil || target != pin.target {
			return errRgWalkChanged
		}
	}
	return self.source.workspace.usable()
}

// Looks up the metadata for an explicit, authorized name.
func (self *rgWalkWorkspaceLinkDirectory) entry(ctx context.Context, name string) (rgWalkEntry, error) {
	if !rgWalkWorkspaceLinkComponent(name) {
		return rgWalkEntry{}, ErrHarnessWorkspacePath
	}
	if err := self.usable(ctx); err != nil {
		return rgWalkEntry{}, err
	}
	entry, _, err := rgWalkWorkspaceLinkStat(self.frame.file, name)
	return entry, err
}

// Counts all listed names while acquiring metadata only for authorized components.
func (self *rgWalkWorkspaceLinkDirectory) entries(ctx context.Context, limit int) ([]rgWalkEntry, error) {
	if err := self.usable(ctx); err != nil {
		return nil, err
	}
	list, err := rgWalkWorkspaceLinkOpenAt(self.frame.file, ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer list.Close()
	var entries []rgWalkEntry
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := self.source.workspace.usable(); err != nil {
			return nil, err
		}
		names, err := list.Readdirnames(max(1, min(limit-len(entries), 128)))
		if len(names) > limit-len(entries) {
			return nil, errRgWalkDirectoryLimit
		}
		for _, name := range names {
			entry := rgWalkEntry{name: name, mode: fs.ModeIrregular}
			if rgWalkWorkspaceLinkComponent(name) {
				current, _, statErr := rgWalkWorkspaceLinkStat(self.frame.file, name)
				if statErr == nil {
					entry = current
				} else if !errors.Is(statErr, fs.ErrNotExist) {
					return nil, statErr
				}
			}
			entries = append(entries, entry)
		}
		if errors.Is(err, io.EOF) {
			return entries, self.usable(ctx)
		}
		if err != nil {
			return nil, harnessWorkspaceError(err)
		}
	}
}

// Checks a terminal entry before it is offered to a visitor.
func (self *rgWalkWorkspaceLinkDirectory) verifyEntry(ctx context.Context, entry rgWalkEntry) error {
	if err := self.usable(ctx); err != nil {
		return err
	}
	_, err := rgWalkWorkspaceLinkCheck(self.frame.file, entry)
	return err
}

// Holds one child directory without opening a substituted link or another file type.
func (self *rgWalkWorkspaceLinkDirectory) openDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	return self.openChild(ctx, entry, false)
}

// Traverses a nonterminal directory without requiring permission to list its entries.
func (self *rgWalkWorkspaceLinkDirectory) openPathDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	return self.openChild(ctx, entry, true)
}

// Opens and revalidates one physical directory with the inherited alias bindings.
func (self *rgWalkWorkspaceLinkDirectory) openChild(ctx context.Context, entry rgWalkEntry, allowSearchOnly bool) (rgWalkDirectory, error) {
	if err := self.verifyEntry(ctx, entry); err != nil {
		return nil, err
	}
	child, err := self.source.openFrame(self.frame, entry, allowSearchOnly)
	if err != nil {
		return nil, err
	}
	directory := &rgWalkWorkspaceLinkDirectory{source: self.source, frame: child, pins: self.pins, routeFrames: self.routeFrames}
	if err := directory.usable(ctx); err != nil {
		directory.close()
		return nil, err
	}
	return directory, nil
}

// Pins a native child to its observed identity before it can be used in either walk.
func (self *rgWalkWorkspaceLinkSource) openFrame(parent *rgWalkWorkspaceLinkFrame, entry rgWalkEntry, allowSearchOnly bool) (*rgWalkWorkspaceLinkFrame, error) {
	if (parent.depth >= self.maxDepth && entry.name != ".") || self.directoryCount >= self.maxDirectoryCount {
		return nil, errRgWalkLinkDepth
	}
	file, err := rgWalkWorkspaceLinkOpenAt(parent.file, entry.name, unix.O_RDONLY|unix.O_DIRECTORY)
	searchOnly := allowSearchOnly && errors.Is(err, syscall.EACCES)
	if searchOnly {
		if err := rgWalkWorkspaceLinkCheckFrame(parent); err != nil {
			return nil, err
		}
		if _, changed := rgWalkWorkspaceLinkCheck(parent.file, entry); changed != nil {
			return nil, changed
		}
		file, err = rgWalkWorkspaceLinkOpenAt(parent.file, entry.name, rgWalkWorkspaceLinkSearchOpenFlags)
	}
	if err != nil {
		if _, changed := rgWalkWorkspaceLinkCheck(parent.file, entry); changed != nil {
			return nil, changed
		}
		return nil, err
	}
	opened, err := rgWalkWorkspaceLinkOpenedEntry(file, entry.name)
	if err == nil && (opened != entry || opened.mode.Type() != fs.ModeDir) {
		err = errRgWalkChanged
	}
	if err == nil {
		_, err = rgWalkWorkspaceLinkCheck(parent.file, entry)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	frame := &rgWalkWorkspaceLinkFrame{file: file, parent: parent, entry: entry, depth: parent.depth + 1, searchOnly: searchOnly}
	if entry.name == "." {
		frame.parent, frame.entry, frame.depth = parent.parent, parent.entry, parent.depth
	}
	if searchOnly {
		if err := rgWalkWorkspaceLinkVerifySearchAccess(frame); err != nil {
			file.Close()
			return nil, err
		}
	}
	self.directoryCount++
	return frame, nil
}

// Compares the opened directory identities along just the current search branch.
func (self *rgWalkWorkspaceLinkDirectory) sameDirectory(other rgWalkDirectory) bool {
	directory, ok := other.(*rgWalkWorkspaceLinkDirectory)
	return ok && self.frame.entry.identity == directory.frame.entry.identity
}

// Tests the repository marker by metadata only. The marker is never offered as a search entry.
func (self *rgWalkWorkspaceLinkDirectory) gitRoot() bool {
	ctx := context.Background()
	if self.usable(ctx) != nil {
		return false
	}
	entry, _, err := rgWalkWorkspaceLinkStat(self.frame.file, ".git")
	return err == nil && (entry.mode.Type() == fs.ModeDir || entry.mode.IsRegular()) && self.usable(ctx) == nil
}

// Releases one owned directory descriptor.
func (self *rgWalkWorkspaceLinkDirectory) close() {
	self.source.closeFrame(self.frame)
}

// Releases the descriptor and its place in the bounded native working set.
func (self *rgWalkWorkspaceLinkSource) closeFrame(frame *rgWalkWorkspaceLinkFrame) {
	frame.file.Close()
	self.directoryCount--
}

// Reads an authorized directory control file using the same no-follow policy.
func (self *rgWalkWorkspaceLinkDirectory) readFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	entry, err := self.entry(ctx, name)
	if err != nil {
		return nil, err
	}
	return self.readEntry(ctx, entry, limit)
}

// Delivers a file body only while the leaf and every alias still match their admitted identities.
func (self *rgWalkWorkspaceLinkDirectory) readEntry(ctx context.Context, entry rgWalkEntry, limit int64) (content []byte, err error) {
	if err := self.usable(ctx); err != nil {
		return nil, err
	}
	defer func() {
		if lifetimeErr := self.usable(ctx); lifetimeErr != nil {
			content, err = nil, lifetimeErr
		}
	}()
	if !entry.mode.IsRegular() {
		return nil, errRgWalkIrregular
	}
	limit = min(limit, self.source.workspace.CapByteCount())
	if limit < 0 {
		return nil, errRgWalkReadLimit
	}
	size, err := rgWalkWorkspaceLinkCheck(self.frame.file, entry)
	if err != nil {
		return nil, err
	}
	if size > limit {
		return nil, errRgWalkReadLimit
	}
	file, info, err := self.openPinnedEntry(entry, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err = rgWalkWorkspaceReadHeldFile(ctx, file, info, limit)
	if _, changed := rgWalkWorkspaceLinkCheck(self.frame.file, entry); changed != nil {
		return nil, changed
	}
	return content, err
}

// Opens a verified leaf for a leased probe without consuming a body grant.
func (self *rgWalkWorkspaceLinkDirectory) probeEntry(ctx context.Context, entry rgWalkEntry) error {
	if !entry.mode.IsRegular() {
		return errRgWalkIrregular
	}
	if err := self.verifyEntry(ctx, entry); err != nil {
		return err
	}
	file, _, err := self.openPinnedEntry(entry, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return err
	}
	defer file.Close()
	return self.usable(ctx)
}

// Checks a terminal directory open without imposing search permission on a bare name or trailing slash.
func (self *rgWalkWorkspaceLinkDirectory) probeDirectoryEntry(ctx context.Context, entry rgWalkEntry, requireDot bool) error {
	if entry.mode.Type() != fs.ModeDir {
		return errRgWalkChanged
	}
	if err := self.verifyEntry(ctx, entry); err != nil {
		return err
	}
	directory, _, err := self.openPinnedEntry(entry, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer directory.Close()
	if requireDot && entry.name != "." {
		if err := self.verifyEntry(ctx, entry); err != nil {
			return err
		}
		// A literal terminal "." requires search permission on the held directory.
		dot, err := rgWalkWorkspaceLinkOpenAt(directory, ".", unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer dot.Close()
		opened, err := rgWalkWorkspaceLinkOpenedEntry(dot, entry.name)
		if err != nil {
			return err
		}
		if opened != entry {
			return errRgWalkChanged
		}
	}
	return self.verifyEntry(ctx, entry)
}

// Acquires a pinned, no-follow descriptor for a body read or an open probe.
func (self *rgWalkWorkspaceLinkDirectory) openPinnedEntry(entry rgWalkEntry, flags int) (*os.File, fs.FileInfo, error) {
	file, err := rgWalkWorkspaceLinkOpenAt(self.frame.file, entry.name, flags)
	if err != nil {
		if _, changed := rgWalkWorkspaceLinkCheck(self.frame.file, entry); changed != nil {
			return nil, nil, changed
		}
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, harnessWorkspaceError(err)
	}
	opened, err := rgWalkWorkspaceLinkInfoEntry(info, entry.name)
	if err == nil && opened != entry {
		err = errRgWalkChanged
	}
	if err == nil {
		_, err = rgWalkWorkspaceLinkCheck(self.frame.file, entry)
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

// Matches the native bounded path lookup on the two supported kernel families.
func rgWalkWorkspaceLinkHopLimit() int {
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return 32
	}
	return 40
}

// Checks whether the remaining spelling only requires the current component to be a directory.
func rgWalkWorkspaceLinkDirectorySuffix(components []string) bool {
	for _, component := range components {
		if component != "" && component != "." {
			return false
		}
	}
	return true
}

// Resolves link targets from the checked parent chain, never from an OS interpretation of a target path.
func (self *rgWalkWorkspaceLinkDirectory) resolveLink(ctx context.Context, entry rgWalkEntry, hops *int) (target rgWalkLinkTarget, err error) {
	if err := self.verifyEntry(ctx, entry); err != nil {
		return rgWalkLinkTarget{}, err
	}
	var opened []*rgWalkWorkspaceLinkFrame
	release := func() {
		for index := len(opened) - 1; index >= 0; index-- {
			self.source.closeFrame(opened[index])
		}
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	frame := self.frame
	pins := slices.Clone(self.pins)
	routeFrames := slices.Clone(self.routeFrames)
	pending := []string{entry.name}
	first := true
	var terminal rgWalkEntry
	var directoryDot bool
	for len(pending) != 0 {
		if err := ctx.Err(); err != nil {
			return rgWalkLinkTarget{}, err
		}
		if err := self.source.workspace.usable(); err != nil {
			return rgWalkLinkTarget{}, err
		}
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if frame.parent == nil {
				return rgWalkLinkTarget{}, ErrHarnessWorkspacePath
			}
			if err := rgWalkWorkspaceLinkCheckParentStep(frame); err != nil {
				return rgWalkLinkTarget{}, err
			}
			// This component still had to be a directory even though the target leaves it.
			if !slices.Contains(routeFrames, frame) {
				routeFrames = append(routeFrames, frame)
			}
			frame = frame.parent
			continue
		}
		if !rgWalkWorkspaceLinkComponent(name) {
			return rgWalkLinkTarget{}, ErrHarnessWorkspacePath
		}
		if err := rgWalkWorkspaceLinkCheckFrame(frame); err != nil {
			return rgWalkLinkTarget{}, err
		}
		current, _, err := rgWalkWorkspaceLinkStat(frame.file, name)
		if err != nil {
			if first && errors.Is(err, fs.ErrNotExist) {
				return rgWalkLinkTarget{}, errRgWalkChanged
			}
			return rgWalkLinkTarget{}, err
		}
		if first && current != entry {
			return rgWalkLinkTarget{}, errRgWalkChanged
		}
		first = false
		if current.mode.Type() == fs.ModeSymlink {
			if *hops >= rgWalkWorkspaceLinkHopLimit() {
				return rgWalkLinkTarget{}, errRgWalkLinkLoop
			}
			(*hops)++
			raw, err := rgWalkWorkspaceLinkReadlink(frame.file, name)
			if err != nil {
				return rgWalkLinkTarget{}, err
			}
			if _, err := rgWalkWorkspaceLinkCheck(frame.file, current); err != nil {
				return rgWalkLinkTarget{}, err
			}
			if raw == "" || strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') {
				return rgWalkLinkTarget{}, ErrHarnessWorkspacePath
			}
			pins = append(pins, rgWalkWorkspaceLinkPin{parent: frame, entry: current, target: raw})
			pending = append(strings.Split(raw, "/"), pending...)
			continue
		}
		if len(pending) == 0 {
			terminal = current
			break
		}
		if current.mode.Type() != fs.ModeDir {
			return rgWalkLinkTarget{}, errRgWalkNotDirectory
		}
		if rgWalkWorkspaceLinkDirectorySuffix(pending) {
			terminal = current
			directoryDot = slices.Contains(pending, ".")
			break
		}
		child, err := self.source.openFrame(frame, current, true)
		if err != nil {
			return rgWalkLinkTarget{}, err
		}
		opened = append(opened, child)
		frame = child
	}
	if terminal.name == "" {
		// Targets ending in dots or parent steps name the current held directory.
		terminal = rgWalkEntry{name: ".", mode: fs.ModeDir, identity: frame.entry.identity}
	}
	parent := &rgWalkWorkspaceLinkDirectory{source: self.source, frame: frame, pins: pins, routeFrames: routeFrames}
	if err := parent.verifyEntry(ctx, terminal); err != nil {
		return rgWalkLinkTarget{}, err
	}
	return rgWalkLinkTarget{directory: parent, entry: terminal, release: release, directoryDot: directoryDot}, nil
}
