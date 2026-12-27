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
	// Reports an admitted directory operand as a traversal issue before descent.
	FilesOnly bool
	// Proves an admitted explicit file-only directory can be opened before reporting its type.
	ProbeDirectoryOperands bool
	// Checks open permission on an explicit recursive directory excluded by a selection-only filter.
	ProbeExcludedDirectoryOperands bool
	// Skips a file or prunes a directory on false. The implicit search root is not a candidate.
	Filter func(rgWalkCandidate) bool
	// Applies ordered workspace globs to discovered paths before ignore, type and hidden rules.
	GlobOverrides *rgWalkGlobOverrides
	// Uses ripgrep's explicit directory ancestor reports on the rooted workspace provider.
	WorkspaceParentIgnores bool
	// Matches discovered regular basenames after ignore veto and before hidden filtering.
	FileType func(string) rgWalkIgnoreMatch
	// Selects which authorized symbolic links can be resolved by a supporting provider.
	LinkMode rgWalkLinkMode
	// Reports a regular operand component required to be a directory as a typed path error.
	ClassifyNotDirectory bool
	// The deepest entries to visit, counted from each operand: 1 for its children alone. Nil has no bound but the settings'.
	MaxDepth *uint64
	// Which ignore files to leave out, and the rules of --ignore-file (rgWalkIgnoreChoice).
	Ignores rgWalkIgnoreChoice
}

// Which of the ignore files a walk follows, past NoIgnore's none of them.
type rgWalkIgnoreChoice struct {
	// Neither .ignore nor .rgignore.
	NoDot bool
	// No .gitignore.
	NoVcs bool
	// No file above an operand.
	NoParent bool
	// .gitignore holds outside a git repository too.
	NoRequireGit bool
	// The rules match without regard to case.
	IgnoreCase bool
	// The files --ignore-file named, a later one before an earlier one. Theirs is the last word, after every other file.
	Files []*rgWalkIgnoreRuleFile
}

// Reports whether the supplied operands need descriptor-relative directory probes.
func (self rgWalkOptions) probesDirectoryOperands(explicit bool) bool {
	if self.FilesOnly {
		return self.ProbeDirectoryOperands
	}
	return explicit && self.ProbeExcludedDirectoryOperands && self.Filter != nil
}

// A file or directory after path validation and any discovery visibility checks.
// Path is relative to the root. DisplayPath preserves the operand spelling.
type rgWalkCandidate struct {
	Path           string
	DisplayPath    string
	Name           string
	Explicit       bool
	IsDirectory    bool
	UnresolvedLink bool
}

// Which symbolic links an opted-in walk can resolve.
type rgWalkLinkMode uint8

const (
	rgWalkLinksNone rgWalkLinkMode = iota
	rgWalkLinksExplicit
	rgWalkLinksAll
)

// A bounded, authorized directory handle. Entry names are single components.
type rgWalkDirectory interface {
	usable(context.Context) error
	entry(context.Context, string) (rgWalkEntry, error)
	entries(context.Context, int) ([]rgWalkEntry, error)
	openDirectory(context.Context, rgWalkEntry) (rgWalkDirectory, error)
	readFile(context.Context, string, int64) ([]byte, error)
	probeEntry(context.Context, rgWalkEntry) error
	gitRoot() bool
	close()
}

// Confirms that a newly authorized directory has the same held identity as a cached parent.
type rgWalkIgnoreParentDirectory interface {
	sameIgnoreParent(context.Context, rgWalkDirectory) bool
}

// Allows a provider to present one proved raw name as a literal operand.
type rgWalkLiteralOperandDirectory interface {
	admitsLiteralOperand(string) bool
}

// A source whose globs count from its own root, since its displayed names begin with an address: a ref's.
type rgWalkGlobRootDirectory interface {
	globsFromRoot() bool
}

// A source that tells a file's own path, whichever link led to it.
type rgWalkHeldPathDirectory interface {
	heldPath(name string) string
}

// Formats a displayed child name while leaving its lookup spelling intact.
type rgWalkDisplayDirectory interface {
	displayComponent(string) string
}

// A source may charge bytes it consumed before deciding to withhold the body.
// The count is in raw input bytes, up to the requested limit.
type rgWalkRead struct {
	// Verified bytes supplied entirely from the local pin cost no download.
	cached    bool
	content   []byte
	byteCount int64
	// The text of a file that is withheld and was searched all the same, without a match, had this many bytes.
	unmatched          bool
	unmatchedByteCount int
}

// Used by directory providers that account for bytes they cannot deliver.
type rgWalkCountedReader interface {
	readFileCounted(context.Context, string, int64) (rgWalkRead, error)
}

// A source with counted reads and held entries must also count reads through
// the verified entry. A named lookup cannot substitute for the held read.
type rgWalkCountedEntryReader interface {
	rgWalkCountedReader
	readEntryCounted(context.Context, rgWalkEntry, int64) (rgWalkRead, error)
}

// Reads bounded bytes from a directory and keeps their cost separate from delivery.
func rgWalkReadDirectoryFile(ctx context.Context, directory rgWalkDirectory, name string, limit int64) (rgWalkRead, error) {
	if reader, ok := directory.(rgWalkCountedReader); ok {
		read, err := reader.readFileCounted(ctx, name, limit)
		return rgWalkCheckReadCount(read, err, limit)
	}
	content, err := directory.readFile(ctx, name, limit)
	return rgWalkRead{content: content, byteCount: int64(len(content))}, err
}

// Keeps both the held entry check and the counted provider's private byte charge.
func rgWalkReadHeldEntry(ctx context.Context, directory rgWalkLinkDirectory, entry rgWalkEntry, limit int64) (rgWalkRead, error) {
	if reader, ok := directory.(rgWalkCountedEntryReader); ok {
		read, err := reader.readEntryCounted(ctx, entry, limit)
		return rgWalkCheckReadCount(read, err, limit)
	}
	if _, ok := directory.(rgWalkCountedReader); ok {
		return rgWalkRead{}, &rgWalkSourceError{cause: errors.New("rg: source cannot count held entry reads")}
	}
	content, err := directory.readEntry(ctx, entry, limit)
	return rgWalkRead{content: content, byteCount: int64(len(content))}, err
}

// Rejects a provider charge below the returned body size or above its read allowance.
func rgWalkCheckReadCount(read rgWalkRead, err error, limit int64) (rgWalkRead, error) {
	if read.byteCount < int64(len(read.content)) || max(0, limit) < read.byteCount {
		return rgWalkRead{}, &rgWalkSourceError{cause: errors.New("rg: invalid source read accounting")}
	}
	return read, err
}

// Checks the open permission of an explicit directory without listing it.
type rgWalkDirectoryOperandProber interface {
	probeDirectoryEntry(context.Context, rgWalkEntry, bool) error
}

// Resolves an alias from a held directory and checks physical directory identity for cycle detection.
type rgWalkLinkDirectory interface {
	rgWalkDirectory
	resolveLink(context.Context, rgWalkEntry, *int) (rgWalkLinkTarget, error)
	openPathDirectory(context.Context, rgWalkEntry) (rgWalkDirectory, error)
	sameDirectory(rgWalkDirectory) bool
	verifyEntry(context.Context, rgWalkEntry) error
	readEntry(context.Context, rgWalkEntry, int64) ([]byte, error)
}

// The pinned terminal entry and parent handle of a resolved alias.
// Releasing this target closes any intermediate handles opened during resolution.
type rgWalkLinkTarget struct {
	directory    rgWalkDirectory
	entry        rgWalkEntry
	release      func()
	directoryDot bool
}

// A directory identity or a regular-file identity supplied by a descriptor-relative provider.
type rgWalkEntryIdentity struct {
	volumeId uint64
	fileId   uint64
}

// A listed name and its type. A withheld row counts against the listing limit
// and is skipped before a candidate can reach either visitor.
type rgWalkEntry struct {
	name     string
	mode     fs.FileMode
	identity rgWalkEntryIdentity
	withheld bool
}

// A resolved operand. The provider validates the canonical path and preserves the user's display spelling.
type rgWalkOperand struct {
	source           int
	path             string
	display          string
	displayRoot      string
	directoryOnly    bool
	literalComponent bool   // The provider has admitted path as one raw name.
	issuePath        string // Set only when the provider admits disclosure of the path.
	err              error
}

// A file offered by the walker. The visitor's return cancels and drains its leased operations.
type rgWalkFile struct {
	Path        string
	DisplayPath string
	Explicit    bool
	PrefixPath  bool
	source      int
	// The file's own path in its source, where a followed link names it by another.
	HeldPath    string
	read        func(int64) ([]byte, error)
	readCounted func(int64) (rgWalkRead, error)
	probe       func() error
}

// One traversal error or ignore-file diagnostic.
type rgWalkIssue struct {
	Path   string
	Err    error
	Ignore *rgWalkIgnoreIssue
	// This ignore issue follows an earlier one in the same report.
	IgnoreContinuation bool
	// This report came from loading the strict ancestors of an explicit directory.
	IgnoreParent bool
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
	errRgWalkDirectoryLimit            = errors.New("rg: directory entry limit reached")
	errRgWalkReadLimit                 = errors.New("rg: file byte limit reached")
	errRgWalkIrregular                 = errors.New("rg: expected a regular file or directory")
	errRgWalkIsDirectory               = errors.New("rg: operand is a directory")
	errRgWalkDirectoryProbeUnsupported = errors.New("rg: rooted directory open probes are unavailable")
	errRgWalkChanged                   = errors.New("rg: workspace entry changed during the walk")
	errRgWalkFileReadClosed            = errors.New("rg: the file visit has ended")
	errRgWalkLinksUnsupported          = errors.New("rg: rooted link traversal is unavailable")
	errRgWalkLinkLoop                  = errors.New("rg: too many levels of symbolic links")
	errRgWalkLinkDepth                 = errors.New("rg: link target exceeded the directory limit")
	errRgWalkDirectoryCycle            = errors.New("rg: recursive directory loop")
	errRgWalkNotDirectory              = errors.New("rg: a path component is not a directory")
	errRgWalkWithheld                  = errors.New("rg: file withheld")
	errRgWalkLiteralOperand            = errors.New("rg: literal operand requires an admitted single component")
)

// A source operation failed its authority or pin check. The source supplies a
// caller-safe cause, since this failure ends the search without path diagnostics.
type rgWalkSourceError struct {
	cause error
}

// Returns the source failure's caller-safe text.
func (self *rgWalkSourceError) Error() string { return self.cause.Error() }

// Preserves the source cause for error classification.
func (self *rgWalkSourceError) Unwrap() error { return self.cause }

// All roots are held by the caller through the walk and its final checks.
type rgWalkPlan struct {
	roots    []rgWalkDirectory
	operands []rgWalkOperand
}

// Releases the roots in reverse acquisition order after all visits drain.
func (self rgWalkPlan) close() {
	for index := len(self.roots) - 1; index >= 0; index-- {
		if root := self.roots[index]; root != nil {
			root.close()
		}
	}
}

// Rechecks each held source and the caller's context.
func (self rgWalkPlan) usable(ctx context.Context) error {
	for _, root := range self.roots {
		if err := root.usable(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// A parsed parent scope from an explicit operand, tied to its still-held directory.
type rgWalkIgnoreParent struct {
	name      string
	directory rgWalkDirectory
	scope     rgWalkIgnore
}

// Holds the preceding operand's strict ancestor chain. The root belongs to the plan.
type rgWalkIgnoreParents []rgWalkIgnoreParent

// Releases the cached child handles in reverse order and clears the chain.
func (self *rgWalkIgnoreParents) close() {
	parents := *self
	*self = nil
	for index := len(parents) - 1; index > 0; index -= 1 {
		parents[index].directory.close()
	}
}

// Holds the budget, visitors and previous workspace parent scopes for one walk.
type rgWalker struct {
	ctx           context.Context
	root          rgWalkDirectory
	source        int
	settings      rgWalkSettings
	options       rgWalkOptions
	visitFile     func(rgWalkFile) bool
	visitIssue    func(rgWalkIssue) bool
	result        rgWalkResult
	terminal      error
	ignoreParents rgWalkIgnoreParents
	// How deep the current operand lies, which MaxDepth counts from.
	operandDepth int
}

// Offers each eligible file in operand order, walking directories in byte-sorted depth-first order.
func rgWalk(ctx context.Context, root rgWalkDirectory, operands []rgWalkOperand, options rgWalkOptions, settings rgWalkSettings, visitFile func(rgWalkFile) bool, visitIssue func(rgWalkIssue) bool) (rgWalkResult, error) {
	return (rgWalkPlan{roots: []rgWalkDirectory{root}, operands: operands}).walk(ctx, options, settings, visitFile, visitIssue)
}

// Walks one plan with shared counters and visitors, retaining argv operand order.
func (self rgWalkPlan) walk(ctx context.Context, options rgWalkOptions, settings rgWalkSettings, visitFile func(rgWalkFile) bool, visitIssue func(rgWalkIssue) bool) (rgWalkResult, error) {
	if settings.MaxDirectoryEntryCount <= 0 || settings.MaxListedEntryCount <= 0 || settings.MaxDirectoryDepth < 0 ||
		settings.MaxIgnoreFileByteCount < 0 || settings.MaxIgnoreByteCount < 0 || visitFile == nil {
		return rgWalkResult{}, errors.New("rg: invalid walk limits or visitor")
	}
	operands := self.operands
	explicit := 0 < len(operands)
	if len(self.roots) == 0 || !explicit && len(self.roots) != 1 {
		return rgWalkResult{}, errors.New("rg: invalid walk roots")
	}
	for _, root := range self.roots {
		if root == nil {
			return rgWalkResult{}, errors.New("rg: missing walk root")
		}
		if options.LinkMode != rgWalkLinksNone {
			if _, ok := root.(rgWalkLinkDirectory); !ok || options.LinkMode > rgWalkLinksAll {
				return rgWalkResult{}, errRgWalkLinksUnsupported
			}
		}
		if options.probesDirectoryOperands(explicit) {
			if _, ok := root.(rgWalkDirectoryOperandProber); !ok {
				return rgWalkResult{}, errRgWalkDirectoryProbeUnsupported
			}
		}
	}
	for _, operand := range operands {
		if operand.source < 0 || len(self.roots) <= operand.source {
			return rgWalkResult{}, errors.New("rg: invalid operand root")
		}
		if operand.literalComponent {
			provider, ok := self.roots[operand.source].(rgWalkLiteralOperandDirectory)
			if !ok || operand.err != nil || operand.path == "" || strings.ContainsAny(operand.path, "/\x00") ||
				!provider.admitsLiteralOperand(operand.path) {
				return rgWalkResult{}, errRgWalkLiteralOperand
			}
		}
	}
	if len(self.roots) > 1 {
		if err := self.usable(ctx); err != nil {
			return rgWalkResult{}, err
		}
	}
	walker := rgWalker{ctx: ctx, settings: settings, options: options, visitFile: visitFile, visitIssue: visitIssue}
	defer walker.ignoreParents.close()
	if !explicit {
		operands = []rgWalkOperand{{path: "."}}
	}
	for _, operand := range operands {
		walker.source, walker.root = operand.source, self.roots[operand.source]
		if !walker.active() {
			break
		}
		walker.operand(operand, len(operands) > 1, explicit)
	}
	walker.ignoreParents.close()
	if walker.terminal == nil {
		walker.terminal = self.usable(ctx)
	}
	return walker.result, walker.terminal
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
	if self.suppressesIssue(issue.Err) {
		return
	}
	if self.active() && self.visitIssue != nil && !self.visitIssue(issue) {
		self.result.Stop = rgWalkVisitorStopped
	}
}

// Never publishes an issue from a withheld path or a failed source admission.
func (self *rgWalker) suppressesIssue(err error) bool {
	var sourceError *rgWalkSourceError
	if errors.As(err, &sourceError) {
		self.terminal = sourceError
		return true
	}
	return errors.Is(err, errRgWalkWithheld)
}

// Preserves the settled prefix on a link-resolution limit.
func (self *rgWalker) linkIssue(display string, err error) {
	if self.suppressesIssue(err) {
		return
	}
	if errors.Is(err, errRgWalkLinkDepth) {
		self.result.Stop = rgWalkDepthLimit
		return
	}
	self.issue(rgWalkIssue{Path: display, Err: err})
}

// Admits a candidate while its authorized source remains usable.
func (self *rgWalker) allows(candidate rgWalkCandidate) bool {
	filter := self.options.Filter
	if filter == nil {
		return true
	}
	if !self.active() {
		return false
	}
	admitted := filter(candidate)
	return self.active() && admitted
}

// Filters the logical operand, then optionally verifies the physical directory's open permission.
func (self *rgWalker) allowsOperand(operand rgWalkOperand, directory rgWalkDirectory, entry rgWalkEntry, name string, explicit bool, directoryDot bool) bool {
	display := operand.display
	if display == "" {
		display = operand.path
	}
	isDirectory := entry.mode.Type() == fs.ModeDir
	if explicit && !self.allows(rgWalkCandidate{
		Path: operand.path, DisplayPath: display, Name: name, Explicit: true, IsDirectory: isDirectory,
	}) {
		if isDirectory && !self.options.FilesOnly && self.options.ProbeExcludedDirectoryOperands && self.active() {
			if err := self.probeDirectoryOperand(operand, directory, entry, directoryDot); err != nil {
				self.issue(rgWalkIssue{Path: display, Err: err})
			}
		}
		return false
	}
	if isDirectory && self.options.FilesOnly {
		var err error
		if explicit && self.options.ProbeDirectoryOperands {
			err = self.probeDirectoryOperand(operand, directory, entry, directoryDot)
		}
		if err == nil {
			err = errRgWalkIsDirectory
		}
		self.issue(rgWalkIssue{Path: display, Err: err})
		return false
	}
	return true
}

// Borrows the physical parent and terminal entry for an open without descent.
func (self *rgWalker) probeDirectoryOperand(operand rgWalkOperand, directory rgWalkDirectory, entry rgWalkEntry, directoryDot bool) error {
	prober, ok := directory.(rgWalkDirectoryOperandProber)
	if !ok {
		return errRgWalkDirectoryProbeUnsupported
	}
	if operand.path == "." {
		// An explicit root operand has no terminal entry lookup in the component walk.
		rootEntry, err := directory.entry(self.ctx, ".")
		if err != nil {
			return err
		}
		entry = rootEntry
	}
	requireDot := directoryDot || strings.HasSuffix(strings.TrimRight(operand.display, "/"), "/.")
	return prober.probeDirectoryEntry(self.ctx, entry, requireDot)
}

// Resolves an operand one component at a time. Named files bypass discovery visibility checks.
func (self *rgWalker) operand(operand rgWalkOperand, prefixFile bool, explicit bool) {
	previousParents := self.ignoreParents
	self.ignoreParents = nil
	defer previousParents.close()
	if operand.err != nil {
		self.issue(rgWalkIssue{Path: operand.issuePath, Err: operand.err})
		return
	}
	directory := self.root
	directories := []rgWalkDirectory{self.root}
	var releaseLinks []func()
	var linksFollowed int
	var retainedParentCount int
	defer func() {
		for index := len(directories) - 1; index >= max(1, retainedParentCount); index -= 1 {
			directories[index].close()
		}
		for index := len(releaseLinks) - 1; index >= 0; index-- {
			releaseLinks[index]()
		}
	}()
	var components []string
	if operand.literalComponent {
		components = []string{operand.path}
	} else if operand.path != "." {
		components = strings.Split(operand.path, "/")
	} else if !self.allowsOperand(operand, directory, rgWalkEntry{name: ".", mode: fs.ModeDir}, ".", explicit, false) {
		return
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
		if entry.withheld {
			return
		}
		parent := directory
		var directoryDot bool
		if entry.mode.Type() == fs.ModeSymlink && self.options.LinkMode != rgWalkLinksNone {
			target, err := directory.(rgWalkLinkDirectory).resolveLink(self.ctx, entry, &linksFollowed)
			if err != nil {
				self.linkIssue(operand.display, err)
				return
			}
			releaseLinks = append(releaseLinks, target.release)
			parent, entry, directoryDot = target.directory, target.entry, target.directoryDot
			if entry.withheld {
				return
			}
		}
		last := index == len(components)-1
		if entry.mode.Type() != fs.ModeDir {
			if !last || operand.directoryOnly || !entry.mode.IsRegular() {
				err := errRgWalkIrregular
				if (self.options.ClassifyNotDirectory || self.options.LinkMode != rgWalkLinksNone) && entry.mode.IsRegular() {
					err = errRgWalkNotDirectory
				}
				self.issue(rgWalkIssue{Path: operand.display, Err: err})
			} else if self.allowsOperand(operand, parent, entry, component, explicit, false) {
				previousParents.close()
				self.file(parent, entry, operand.path, operand.display, true, prefixFile)
			}
			return
		}
		if last && !self.allowsOperand(operand, parent, entry, component, explicit, directoryDot) {
			return
		}
		if index >= self.settings.MaxDirectoryDepth {
			self.result.Stop = rgWalkDepthLimit
			return
		}
		if linkDirectory, ok := parent.(rgWalkLinkDirectory); !last && ok {
			directory, err = linkDirectory.openPathDirectory(self.ctx, entry)
		} else {
			directory, err = parent.openDirectory(self.ctx, entry)
		}
		if err != nil {
			self.linkIssue(operand.display, err)
			return
		}
		directories = append(directories, directory)
	}
	scope, _ := newRgWalkIgnore(self.options.NoIgnore, rgWalkIgnoreFiles{}, nil)
	scope.inGit = self.options.Ignores.NoRequireGit
	self.operandDepth = len(components)
	if _, supported := self.root.(rgWalkIgnoreParentDirectory); supported && explicit && len(directories) > 1 &&
		self.options.WorkspaceParentIgnores && !self.options.NoIgnore && !self.options.Ignores.NoParent && self.options.LinkMode == rgWalkLinksNone {
		parentDirectories := directories[:len(directories)-1]
		scope, parents := self.loadIgnoreParents(scope, parentDirectories, components, previousParents)
		previousParents.close()
		if !self.active() {
			return
		}
		self.ignoreParents, retainedParentCount = parents, len(parents)
		directoryDisplay := operand.display
		if directoryDisplay == "" {
			directoryDisplay = operand.path
		}
		scope = self.enter(scope, directory, components[len(components)-1], directoryDisplay, nil)
		self.directory(directory, scope, operand.path, operand.display, len(components), nil)
		return
	}
	previousParents.close()
	var directoryPath string
	ancestorDisplay := operand.displayRoot
	for index, ancestor := range directories {
		var name string
		if index > 0 {
			name = components[index-1]
			directoryPath = rgWalkChildPath(directoryPath, name)
			ancestorDisplay = self.displayChild(ancestorDisplay, name)
		}
		directoryDisplay := ancestorDisplay
		if index == len(directories)-1 && operand.display != "" {
			directoryDisplay = operand.display
		}
		if directoryDisplay == "" {
			directoryDisplay = "."
		}
		if self.options.Ignores.NoParent && index < len(directories)-1 {
			// what a file above the operand would say is left out, but where a git repository begins is not
			scope, _ = scope.enter(name, rgWalkIgnoreFiles{GitRoot: !self.options.NoIgnore && ancestor.gitRoot()}, nil)
			continue
		}
		scope = self.enter(scope, ancestor, name, directoryDisplay, nil)
		if !self.active() {
			return
		}
	}
	self.directory(directory, scope, directoryPath, operand.display, len(components), nil)
}

// Reuses the preceding operand's common, still-authorized prefix and loads the remaining parents in order.
func (self *rgWalker) loadIgnoreParents(scope rgWalkIgnore, directories []rgWalkDirectory, components []string, previous rgWalkIgnoreParents) (rgWalkIgnore, rgWalkIgnoreParents) {
	parents := make(rgWalkIgnoreParents, 0, len(directories))
	sharedCount := len(previous)
	var path string
	report := rgWalkIgnoreReport{parent: true}
	for index, directory := range directories {
		if !self.active() {
			return scope, nil
		}
		var name string
		if index > 0 {
			name = components[index-1]
			path = rgWalkChildPath(path, name)
		}
		if index < sharedCount {
			cached := previous[index]
			// The scope's path and rule offsets are tied to its admitted component spelling.
			if held, ok := directory.(rgWalkIgnoreParentDirectory); ok && name == cached.name && held.sameIgnoreParent(self.ctx, cached.directory) {
				scope = cached.scope
			} else {
				sharedCount = index
			}
		}
		if index >= sharedCount {
			scope = self.enter(scope, directory, name, rgWalkChildPath(".", path), &report)
		}
		// A changed control file also makes all scopes below this parent incomplete.
		if !report.changed {
			parents = append(parents, rgWalkIgnoreParent{name: name, directory: directory, scope: scope})
		}
	}
	return scope, parents
}

// Streams ignore diagnostics and notes a changed control read anywhere in the report.
type rgWalkIgnoreReport struct {
	parent       bool
	continuation bool
	changed      bool
}

// Loads control files in order. A stopped diagnostic visitor prevents loading the next file.
func (self *rgWalker) enter(scope rgWalkIgnore, directory rgWalkDirectory, name string, display string, report *rgWalkIgnoreReport) rgWalkIgnore {
	if self.options.NoIgnore || !self.active() {
		return scope
	}
	scope, _ = scope.enter(name, rgWalkIgnoreFiles{GitRoot: directory.gitRoot()}, nil)
	if report == nil {
		report = &rgWalkIgnoreReport{}
	}
	visitIssue := func(issue rgWalkIgnoreIssue) bool {
		self.issue(rgWalkIssue{Path: display, Ignore: &issue, IgnoreParent: report.parent, IgnoreContinuation: report.continuation})
		report.continuation = true
		return self.active()
	}
	for _, fileName := range [...]string{".rgignore", ".ignore", ".gitignore"} {
		if !self.active() {
			return scope
		}
		if vcs := fileName == ".gitignore"; vcs && self.options.Ignores.NoVcs || !vcs && self.options.Ignores.NoDot {
			continue
		}
		remaining := self.settings.MaxIgnoreByteCount - self.result.IgnoreByteCount
		limit := min(remaining, self.settings.MaxIgnoreFileByteCount)
		read, err := rgWalkReadDirectoryFile(self.ctx, directory, fileName, limit)
		self.result.IgnoreByteCount += read.byteCount
		if self.suppressesIssue(err) && self.terminal != nil {
			return scope
		}
		if errors.Is(err, errRgWalkReadLimit) {
			self.result.Stop = rgWalkIgnoreByteLimit
			return scope
		}
		if err != nil {
			if report.parent && errors.Is(err, errRgWalkChanged) {
				report.changed = true
			}
			// The reference's directory ignore loader suppresses I/O errors for those files.
			continue
		}
		files := rgWalkIgnoreFiles{IgnoreCase: self.options.Ignores.IgnoreCase}
		switch fileName {
		case ".rgignore":
			files.RgIgnore = read.content
		case ".ignore":
			files.Ignore = read.content
		case ".gitignore":
			files.GitIgnore = read.content
		}
		scope, _ = scope.enter("", files, visitIssue)
	}
	return scope
}

// Physical directory identities along the current search branch.
type rgWalkDirectoryAncestor struct {
	directory rgWalkDirectory
	parent    *rgWalkDirectoryAncestor
}

// Tests logical discovery visibility after obtaining the entry type.
func (self *rgWalker) visible(scope rgWalkIgnore, path string, display string, name string, mode fs.FileMode, fileType func(string) rgWalkIgnoreMatch) bool {
	isDirectory := mode.Type() == fs.ModeDir
	if overrides := self.options.GlobOverrides; overrides != nil {
		from := display
		if source, ok := self.root.(rgWalkGlobRootDirectory); ok && source.globsFromRoot() {
			from = path
		}
		match, err := overrides.match(self.ctx, rgWalkChildPath(from, name), isDirectory)
		if err != nil {
			self.terminal = err
			return false
		}
		if match != rgWalkIgnoreUnmatched {
			return match == rgWalkIgnoreInclude
		}
	}
	match := scope.match(name, isDirectory)
	if match == rgWalkIgnoreUnmatched {
		match = rgWalkIgnoreFilesMatch(self.options.Ignores.Files, rgWalkChildPath(path, name), isDirectory)
	}
	if match != rgWalkIgnoreExclude && mode.IsRegular() && fileType != nil {
		if typeMatch := fileType(name); typeMatch != rgWalkIgnoreUnmatched {
			match = typeMatch
		}
	}
	hidden := strings.HasPrefix(name, ".") && (fileType == nil || !rgTypeBasenameMissing(name))
	return match != rgWalkIgnoreExclude && (match != rgWalkIgnoreUnmatched || self.options.Hidden || !hidden)
}

// Lists a complete directory before applying its deterministic depth-first order.
func (self *rgWalker) directory(directory rgWalkDirectory, scope rgWalkIgnore, path string, display string, depth int, ancestor *rgWalkDirectoryAncestor) {
	if !self.active() {
		return
	}
	if limit := self.options.MaxDepth; limit != nil && *limit <= uint64(depth-self.operandDepth) {
		return
	}
	remaining := self.settings.MaxListedEntryCount - self.result.ListedCount
	limit := min(remaining, self.settings.MaxDirectoryEntryCount)
	entries, err := directory.entries(self.ctx, limit)
	if self.suppressesIssue(err) {
		return
	}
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
	if self.options.LinkMode != rgWalkLinksNone {
		ancestor = &rgWalkDirectoryAncestor{directory: directory, parent: ancestor}
	}
	for _, entry := range entries {
		if !self.active() {
			return
		}
		if ancestor != nil {
			if err := directory.usable(self.ctx); err != nil {
				self.linkIssue(display, err)
				return
			}
		}
		self.directoryEntry(directory, scope, path, display, depth, ancestor, entry)
	}
}

// Preserves the logical spelling and scope of a discovered alias.
func (self *rgWalker) directoryEntry(directory rgWalkDirectory, scope rgWalkIgnore, path string, display string, depth int, ancestor *rgWalkDirectoryAncestor, entry rgWalkEntry) {
	if entry.withheld {
		return
	}
	name := entry.name
	fileType := self.options.FileType
	if entry.mode.Type() == fs.ModeSymlink {
		// What it leads to is not known yet: it is followed where a link, a directory or a file of its name would be
		// taken. A file it leads to is then judged by the link's name, its type with it.
		if self.options.LinkMode != rgWalkLinksAll || !self.visible(scope, path, display, name, fs.ModeSymlink, nil) &&
			!self.visible(scope, path, display, name, fs.ModeDir, nil) && !self.visible(scope, path, display, name, 0, fileType) {
			return
		}
		var linksFollowed int
		target, err := directory.(rgWalkLinkDirectory).resolveLink(self.ctx, entry, &linksFollowed)
		if err != nil {
			if self.suppressesIssue(err) {
				return
			}
			candidate := rgWalkCandidate{
				Path: rgWalkChildPath(path, name), DisplayPath: self.displayChild(display, name), Name: name, UnresolvedLink: true,
			}
			if self.visible(scope, path, display, name, fs.ModeSymlink, nil) && self.allows(candidate) {
				self.linkIssue(candidate.DisplayPath, err)
			}
			return
		}
		defer target.release()
		directory, entry = target.directory, target.entry
		if entry.withheld {
			return
		}
	}
	isDirectory := entry.mode.Type() == fs.ModeDir
	if !isDirectory && !entry.mode.IsRegular() || !self.visible(scope, path, display, name, entry.mode, fileType) {
		return
	}
	candidate := rgWalkCandidate{
		Path: rgWalkChildPath(path, name), DisplayPath: self.displayChild(display, name), Name: name, IsDirectory: isDirectory,
	}
	if !self.allows(candidate) {
		return
	}
	if !candidate.IsDirectory {
		self.file(directory, entry, candidate.Path, candidate.DisplayPath, false, true)
		return
	}
	if depth >= self.settings.MaxDirectoryDepth {
		self.result.Stop = rgWalkDepthLimit
		return
	}
	child, err := directory.openDirectory(self.ctx, entry)
	if err != nil {
		self.linkIssue(candidate.DisplayPath, err)
		return
	}
	defer child.close()
	for frame := ancestor; frame != nil; frame = frame.parent {
		if child.(rgWalkLinkDirectory).sameDirectory(frame.directory) {
			self.issue(rgWalkIssue{Path: candidate.DisplayPath, Err: errRgWalkDirectoryCycle})
			return
		}
	}
	childScope := self.enter(scope, child, name, candidate.DisplayPath, nil)
	self.directory(child, childScope, candidate.Path, candidate.DisplayPath, depth+1, ancestor)
}

// Offers file operations for this visit and drains them before releasing the directory.
func (self *rgWalker) file(directory rgWalkDirectory, entry rgWalkEntry, path string, display string, explicit bool, prefix bool) {
	if !self.active() {
		return
	}
	linkDirectory, linked := directory.(rgWalkLinkDirectory)
	if linked {
		if err := linkDirectory.verifyEntry(self.ctx, entry); err != nil {
			self.linkIssue(display, err)
			return
		}
	}
	self.result.FileCount += 1
	var stateLock sync.Mutex
	var activeOperations sync.WaitGroup
	var visitContext context.Context
	var cancelVisit context.CancelFunc
	var sourceError *rgWalkSourceError
	closed := false
	acquire := func() (context.Context, error) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if closed {
			return nil, errRgWalkFileReadClosed
		}
		if err := self.ctx.Err(); err != nil {
			return nil, err
		}
		if visitContext == nil {
			visitContext, cancelVisit = context.WithCancel(self.ctx)
		}
		activeOperations.Add(1)
		return visitContext, nil
	}
	withheldOrFailed := func(err error) bool {
		var failure *rgWalkSourceError
		if errors.As(err, &failure) {
			stateLock.Lock()
			if sourceError == nil {
				sourceError = failure
			}
			stateLock.Unlock()
			return true
		}
		return errors.Is(err, errRgWalkWithheld)
	}
	readCounted := func(limit int64) (rgWalkRead, error) {
		ctx, err := acquire()
		if err != nil {
			return rgWalkRead{}, err
		}
		defer activeOperations.Done()
		var read rgWalkRead
		if linked {
			read, err = rgWalkReadHeldEntry(ctx, linkDirectory, entry, limit)
		} else {
			read, err = rgWalkReadDirectoryFile(ctx, directory, entry.name, limit)
		}
		if withheldOrFailed(err) {
			read.content = nil
			return read, err
		}
		if lifetimeErr := directory.usable(ctx); lifetimeErr != nil {
			withheldOrFailed(lifetimeErr)
			read.content = nil
			return read, lifetimeErr
		}
		return read, err
	}
	held := path
	if source, ok := directory.(rgWalkHeldPathDirectory); ok {
		held = source.heldPath(entry.name)
	}
	file := rgWalkFile{
		Path: path, DisplayPath: display, Explicit: explicit, PrefixPath: prefix, HeldPath: held, source: self.source,
		readCounted: readCounted,
		read: func(limit int64) ([]byte, error) {
			read, err := readCounted(limit)
			return read.content, err
		},
		probe: func() error {
			ctx, err := acquire()
			if err != nil {
				return err
			}
			defer activeOperations.Done()
			err = directory.probeEntry(ctx, entry)
			if withheldOrFailed(err) {
				return err
			}
			if lifetimeErr := directory.usable(ctx); lifetimeErr != nil {
				withheldOrFailed(lifetimeErr)
				return lifetimeErr
			}
			return err
		},
	}
	keepGoing := func() bool {
		defer func() {
			func() {
				stateLock.Lock()
				defer stateLock.Unlock()
				closed = true
				if cancelVisit != nil {
					cancelVisit()
				}
			}()
			activeOperations.Wait()
		}()
		return self.visitFile(file)
	}()
	if sourceError != nil {
		self.terminal = sourceError
	} else if !keepGoing {
		self.result.Stop = rgWalkVisitorStopped
	}
}

// Keeps the original operand spelling and renders one newly discovered component.
func (self *rgWalker) displayChild(parent string, name string) string {
	if source, ok := self.root.(rgWalkDisplayDirectory); ok {
		name = source.displayComponent(name)
	}
	return rgWalkChildPath(parent, name)
}

// Joins a child to the current path, keeping the explicit operand's display spelling.
func rgWalkChildPath(parent string, child string) string {
	if parent == "" || strings.HasSuffix(parent, "/") {
		return parent + child
	}
	return parent + "/" + child
}
