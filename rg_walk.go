//go:build !ios_extension

// The bundled rg's traversal over an authorized directory tree (DESIGN-COMPUTE §32.4).
// Each directory settles its own entries in byte order. Only a file visitor can request file bodies.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"
)

// Limits owned by one search. Directory counts include entries that filters subsequently skip.
// Ignore bytes cover the control files read by the walk. The file visitor owns the text read budget.
type rgWalkSettings struct {
	MaxDirectoryEntryCount int
	MaxListedEntryCount    int
	MaxDirectoryDepth      int
	MaxIgnoreFileByteCount int64
	MaxIgnoreByteCount     int64
}

// The directory controls shared by path enumeration and search.
type rgWalkOptions struct {
	Hidden   bool
	NoIgnore bool
}

// A bounded, authorized directory handle. Entry names are single components.
type rgWalkDirectory interface {
	usable(context.Context) error
	entry(context.Context, string) (rgWalkEntry, error)
	entries(context.Context, int) ([]rgWalkEntry, error)
	openDirectory(context.Context, rgWalkEntry) (rgWalkDirectory, error)
	readFile(context.Context, string, int64) ([]byte, error)
	gitRoot() bool
	close()
}

// A listed name and its type. A provider marks ineligible names irregular.
type rgWalkEntry struct {
	name string
	mode fs.FileMode
}

// A resolved operand. The provider validates the canonical path and preserves the user's display spelling.
type rgWalkOperand struct {
	path          string
	display       string
	directoryOnly bool
	err           error
}

// A file offered by the walker. The visitor's return closes the reader and cancels outstanding reads.
type rgWalkFile struct {
	Path        string
	DisplayPath string
	Explicit    bool
	PrefixPath  bool
	read        func(int64) ([]byte, error)
}

// One traversal error or an ignore-file issue. Ignore issues are warnings.
type rgWalkIssue struct {
	Path   string
	Err    error
	Ignore *rgWalkIgnoreIssue
}

// A traversal stop preserves the entries already offered and names the limit that ended the walk.
type rgWalkStop uint8

const (
	rgWalkComplete rgWalkStop = iota
	rgWalkVisitorStopped
	rgWalkDirectoryEntryLimit
	rgWalkListedEntryLimit
	rgWalkDepthLimit
	rgWalkIgnoreByteLimit
)

// Counts describe the directories fully listed and the file visits begun before the stop.
// A complete walk also requires a nil error from its source.
type rgWalkResult struct {
	Stop            rgWalkStop
	ListedCount     int
	FileCount       int
	IgnoreByteCount int64
}

var (
	errRgWalkDirectoryLimit = errors.New("rg: directory entry limit reached")
	errRgWalkReadLimit      = errors.New("rg: file byte limit reached")
	errRgWalkIrregular      = errors.New("rg: expected a regular file or directory")
	errRgWalkChanged        = errors.New("rg: workspace entry changed during the walk")
	errRgWalkFileReadClosed = errors.New("rg: the file visit has ended")
)

// Holds the budget and visitors for one walk.
type rgWalker struct {
	ctx        context.Context
	root       rgWalkDirectory
	settings   rgWalkSettings
	options    rgWalkOptions
	visitFile  func(rgWalkFile) bool
	visitIssue func(rgWalkIssue) bool
	result     rgWalkResult
	terminal   error
}

// Offers each eligible file in operand order, walking directories in byte-sorted depth-first order.
func rgWalk(ctx context.Context, root rgWalkDirectory, operands []rgWalkOperand, options rgWalkOptions, settings rgWalkSettings, visitFile func(rgWalkFile) bool, visitIssue func(rgWalkIssue) bool) (rgWalkResult, error) {
	if settings.MaxDirectoryEntryCount <= 0 || settings.MaxListedEntryCount <= 0 || settings.MaxDirectoryDepth < 0 ||
		settings.MaxIgnoreFileByteCount < 0 || settings.MaxIgnoreByteCount < 0 || visitFile == nil {
		return rgWalkResult{}, errors.New("rg: invalid walk limits or visitor")
	}
	self := rgWalker{ctx: ctx, root: root, settings: settings, options: options, visitFile: visitFile, visitIssue: visitIssue}
	if len(operands) == 0 {
		operands = []rgWalkOperand{{path: "."}}
	}
	for _, operand := range operands {
		if !self.active() {
			break
		}
		self.operand(operand, len(operands) > 1)
	}
	if self.terminal == nil {
		self.terminal = root.usable(ctx)
	}
	return self.result, self.terminal
}

// Rechecks the source lifetime before using directory entries already in memory.
func (self *rgWalker) active() bool {
	if self.result.Stop != rgWalkComplete || self.terminal != nil {
		return false
	}
	self.terminal = self.root.usable(self.ctx)
	return self.terminal == nil
}

// Reports a recoverable traversal error without exposing an unauthorized path.
func (self *rgWalker) issue(issue rgWalkIssue) {
	if self.active() && self.visitIssue != nil && !self.visitIssue(issue) {
		self.result.Stop = rgWalkVisitorStopped
	}
}

// Resolves an operand one component at a time. An explicit file bypasses discovery filters.
func (self *rgWalker) operand(operand rgWalkOperand, prefixFile bool) {
	if operand.err != nil {
		self.issue(rgWalkIssue{Err: operand.err})
		return
	}
	directory := self.root
	directories := []rgWalkDirectory{self.root}
	defer func() {
		for index := len(directories) - 1; index > 0; index -= 1 {
			directories[index].close()
		}
	}()
	var components []string
	if operand.path != "." {
		components = strings.Split(operand.path, "/")
	}
	for index, component := range components {
		if !self.active() {
			return
		}
		entry, err := directory.entry(self.ctx, component)
		if err != nil {
			self.issue(rgWalkIssue{Path: operand.display, Err: err})
			return
		}
		if entry.mode.Type() != fs.ModeDir {
			if index == len(components)-1 && !operand.directoryOnly && entry.mode.IsRegular() {
				self.file(directory, entry, operand.path, operand.display, true, prefixFile)
			} else {
				self.issue(rgWalkIssue{Path: operand.display, Err: errRgWalkIrregular})
			}
			return
		}
		if index >= self.settings.MaxDirectoryDepth {
			self.result.Stop = rgWalkDepthLimit
			return
		}
		directory, err = directory.openDirectory(self.ctx, entry)
		if err != nil {
			self.issue(rgWalkIssue{Path: operand.display, Err: err})
			return
		}
		directories = append(directories, directory)
	}
	scope, _ := newRgWalkIgnore(self.options.NoIgnore, rgWalkIgnoreFiles{}, nil)
	var directoryPath string
	for index, ancestor := range directories {
		var name string
		if index > 0 {
			name = components[index-1]
			directoryPath = rgWalkChildPath(directoryPath, name)
		}
		directoryDisplay := directoryPath
		if index == len(directories)-1 && operand.display != "" {
			directoryDisplay = operand.display
		}
		if directoryDisplay == "" {
			directoryDisplay = "."
		}
		scope = self.enter(scope, ancestor, name, directoryDisplay)
		if !self.active() {
			return
		}
	}
	self.directory(directory, scope, directoryPath, operand.display, len(components))
}

// Loads control files in order. A stopped diagnostic visitor prevents loading the next file.
func (self *rgWalker) enter(scope rgWalkIgnore, directory rgWalkDirectory, name string, display string) rgWalkIgnore {
	if self.options.NoIgnore || !self.active() {
		return scope
	}
	scope, _ = scope.enter(name, rgWalkIgnoreFiles{GitRoot: directory.gitRoot()}, nil)
	for _, fileName := range [...]string{".rgignore", ".ignore", ".gitignore"} {
		if !self.active() {
			return scope
		}
		remaining := self.settings.MaxIgnoreByteCount - self.result.IgnoreByteCount
		limit := min(remaining, self.settings.MaxIgnoreFileByteCount)
		content, err := directory.readFile(self.ctx, fileName, limit)
		self.result.IgnoreByteCount += int64(len(content))
		if errors.Is(err, errRgWalkReadLimit) {
			self.result.Stop = rgWalkIgnoreByteLimit
			return scope
		}
		if err != nil {
			// The reference's directory ignore loader suppresses I/O errors for those files.
			continue
		}
		var files rgWalkIgnoreFiles
		switch fileName {
		case ".rgignore":
			files.RgIgnore = content
		case ".ignore":
			files.Ignore = content
		case ".gitignore":
			files.GitIgnore = content
		}
		scope, _ = scope.enter("", files, func(issue rgWalkIgnoreIssue) bool {
			self.issue(rgWalkIssue{Path: display, Ignore: &issue})
			return self.active()
		})
	}
	return scope
}

// Lists a complete directory before applying its deterministic depth-first order.
func (self *rgWalker) directory(directory rgWalkDirectory, scope rgWalkIgnore, path string, display string, depth int) {
	if !self.active() {
		return
	}
	remaining := self.settings.MaxListedEntryCount - self.result.ListedCount
	limit := min(remaining, self.settings.MaxDirectoryEntryCount)
	entries, err := directory.entries(self.ctx, limit)
	if errors.Is(err, errRgWalkDirectoryLimit) {
		self.result.Stop = rgWalkDirectoryEntryLimit
		if remaining <= self.settings.MaxDirectoryEntryCount {
			self.result.Stop = rgWalkListedEntryLimit
		}
		return
	}
	if err != nil {
		self.issue(rgWalkIssue{Path: display, Err: err})
		return
	}
	self.result.ListedCount += len(entries)
	slices.SortFunc(entries, func(a, b rgWalkEntry) int { return strings.Compare(a.name, b.name) })
	for _, entry := range entries {
		if !self.active() {
			return
		}
		isDirectory := entry.mode.Type() == fs.ModeDir
		if !isDirectory && !entry.mode.IsRegular() {
			continue
		}
		match := scope.match(entry.name, isDirectory)
		if match == rgWalkIgnoreExclude || match == rgWalkIgnoreUnmatched && !self.options.Hidden && strings.HasPrefix(entry.name, ".") {
			continue
		}
		childPath := rgWalkChildPath(path, entry.name)
		childDisplay := rgWalkChildPath(display, entry.name)
		if !isDirectory {
			self.file(directory, entry, childPath, childDisplay, false, true)
			continue
		}
		if depth >= self.settings.MaxDirectoryDepth {
			self.result.Stop = rgWalkDepthLimit
			return
		}
		child, err := directory.openDirectory(self.ctx, entry)
		if err != nil {
			self.issue(rgWalkIssue{Path: childDisplay, Err: err})
			continue
		}
		func() {
			defer child.close()
			childScope := self.enter(scope, child, entry.name, childDisplay)
			self.directory(child, childScope, childPath, childDisplay, depth+1)
		}()
	}
}

// Offers a reader for this visit and drains its admitted reads before releasing the directory.
func (self *rgWalker) file(directory rgWalkDirectory, entry rgWalkEntry, path string, display string, explicit bool, prefix bool) {
	if !self.active() {
		return
	}
	self.result.FileCount += 1
	var stateLock sync.Mutex
	var activeReads sync.WaitGroup
	var readContext context.Context
	var cancelReads context.CancelFunc
	closed := false
	file := rgWalkFile{
		Path: path, DisplayPath: display, Explicit: explicit, PrefixPath: prefix,
		read: func(limit int64) ([]byte, error) {
			ctx, err := func() (context.Context, error) {
				stateLock.Lock()
				defer stateLock.Unlock()
				if closed {
					return nil, errRgWalkFileReadClosed
				}
				if err := self.ctx.Err(); err != nil {
					return nil, err
				}
				if readContext == nil {
					readContext, cancelReads = context.WithCancel(self.ctx)
				}
				activeReads.Add(1)
				return readContext, nil
			}()
			if err != nil {
				return nil, err
			}
			defer activeReads.Done()
			content, err := directory.readFile(ctx, entry.name, limit)
			if err := directory.usable(ctx); err != nil {
				return nil, err
			}
			return content, err
		},
	}
	keepGoing := func() bool {
		defer func() {
			func() {
				stateLock.Lock()
				defer stateLock.Unlock()
				closed = true
				if cancelReads != nil {
					cancelReads()
				}
			}()
			activeReads.Wait()
		}()
		return self.visitFile(file)
	}()
	if !keepGoing {
		self.result.Stop = rgWalkVisitorStopped
	}
}

// Joins a child to the current path, keeping the explicit operand's display spelling.
func rgWalkChildPath(parent string, child string) string {
	if parent == "" || strings.HasSuffix(parent, "/") {
		return parent + child
	}
	return parent + "/" + child
}
