//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Searching a worktree the bundled git cloned sparse (DESIGN-COMPUTE §32.4's Worktrees, §13.4's clone row, D-GIT-2): rg
// and grep over an agent's workspace or a terminal's directory find the paths the clone left unfetched where a full
// clone holds them, and fetch of them only what the search has to read.
//
//	overlay  a directory of such a worktree offers its files on disk and, in the walk's own order beside them, each path
//	         the worktree's index lists and its checkout left out (GitIndexEntry.Unwritten); a name on disk wins. The
//	         walker judges both alike, so globs, types, ignore files and hidden names hold for an unfetched path too
//	order    the first unfetched file the search reaches walks the same operands once more, reading no file, for the
//	         unfetched files the search is going to ask for, in its order
//	narrow   the index of the ref each one's blob came from is asked about them together (GitRepository.rgRuledOut):
//	         one whose rows show it holds no match is passed over unread. A search every file can match, --files, and
//	         a question that fails narrow nothing
//	fetch    a file left is read as git's lazy fetch reads it, through the promisor into the worktree's own store, with
//	         the few after it that the search will read next; the taint of an untrusted push comes first (§13.6). An
//	         unfetched ignore file is fetched, since the rules in it decide what is searched
//	size     one past the read's limit, by the size its promise states, is refused before it is fetched. A worktree that
//	         borrows the device's store has its promises there, so its host is asked for the sizes, of many files
//	         together; a question that fails refuses nothing
//	missing  a file that cannot be fetched is counted, never passed over in silence: the search says how many it could
//	         not read and why, and ends with exit status 2. After a few failures it stops trying
//	links    a link on disk is followed over the files on disk alone; an unfetched link is followed nowhere
//	others   a worktree with no .git/ur/state, or one never cloned sparse, is searched as it stands on disk
//
// The worktree itself is opened to read: no config is cleaned, no index refreshed. One search's: not safe for
// concurrent use, though two searches may fetch into one worktree at once, whose store takes an object whole or not at
// all.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
)

var (
	// An unfetched link a search was asked to follow.
	errRgSparseLink = errors.New("a link this sparse clone has not fetched")
	// A blob whose fetch answered without bringing it.
	errRgSparseUnfetched = errors.New("the fetch did not bring the file")
)

// How much of a sparse worktree one search asks for at once.
type rgSparseSettings struct {
	// The most unfetched paths, and their bytes, in one question to the index or for sizes: 4,096 and 1 MiB, within one
	// request to the daemon.
	QuestionPathCount int
	QuestionByteCount int
	// The most files, and their bytes, one fetch brings: 64 and 8 MiB. A larger file comes alone.
	FetchFileCount int
	FetchByteCount uint64
	// The fetches that may fail before the search stops asking: 3.
	FetchFailureCount int
	// How the worktree's own files are read.
	Git *GitSettings
}

// The settings of a workspace search.
func defaultRgSparseSettings() *rgSparseSettings {
	return &rgSparseSettings{
		QuestionPathCount: 4096, QuestionByteCount: 1024 * 1024,
		FetchFileCount: 64, FetchByteCount: 8 * 1024 * 1024, FetchFailureCount: 3,
		Git: DefaultGitSettings(),
	}
}

// What a search asks of a sparse worktree's surroundings: in this process for an agent's workspace, of the daemon for
// a terminal, which holds no network.
type rgSparseHost interface {
	// Opens the worktree whose top is name in the searched workspace, "." for the one the workspace itself lies in; nil
	// for a directory no bundled git keeps.
	open(ctx context.Context, name string) (*rgSparseOpened, error)
	// Those of paths the ref's index shows hold no match of query.
	ruleOut(ctx context.Context, worktree *rgSparseWorktree, query *SearchQuery, paths []string) ([]string, error)
	// The size of each of paths' blobs, by path, of those the worktree's surroundings know.
	sizes(ctx context.Context, worktree *rgSparseWorktree, paths []string) (map[string]uint64, error)
	// Brings the blobs of paths into the worktree's own objects.
	fetch(ctx context.Context, worktree *rgSparseWorktree, paths []string) error
}

// A worktree's directory as its host opened it.
type rgSparseOpened struct {
	fileSystem GitFileSystem
	close      func() error
	// Its top on the host's file system.
	dir string
	// Where the searched workspace lies in it, "." at its top.
	inside string
}

// One sparse worktree and what its checkout left out.
type rgSparseWorktree struct {
	*rgSparseOpened
	repository *GitRepository
	// The unfetched files by their path in the worktree; each name that is or leads to one, by its path; and the same
	// names by their directory.
	files       map[string]*rgSparseFile
	names       map[string]rgWalkEntry
	directories map[string][]rgWalkEntry
	// The ignore files among them, in the index's order.
	ignoreFiles []*rgSparseFile
}

// One path the checkout left out.
type rgSparseFile struct {
	worktree *rgSparseWorktree
	path     string
	mode     fs.FileMode
	oid      EvsGitOid
	// Read when the file is first asked for: whether the worktree's own objects hold its blob, and the size its promise
	// states.
	looked    bool
	held      bool
	byteCount uint64
	// Its size is known, or was asked for and is known to nobody.
	sized bool
	// The index shows it holds no match.
	ruledOut bool
	// Its blob could not be fetched, which is counted once.
	missed bool
}

// Reads whether the blob is held and, where it is not, the size its promise states.
func (self *rgSparseFile) look() {
	if self.looked {
		return
	}
	self.looked = true
	repository := self.worktree.repository
	if self.held = repository.objects.Local(self.oid); self.held {
		return
	}
	if locator, err := repository.promises.read(self.oid); err == nil && locator != nil {
		self.byteCount, self.sized = locator.Size, true
	}
}

// One search's view of the sparse worktrees in its workspace.
type rgSparseSearch struct {
	host     rgSparseHost
	settings *rgSparseSettings
	// What a match needs, asked for once the search reaches an unfetched file: empty for one every file can match.
	query func() (*SearchQuery, error)
	// The searched workspace's root, opened anew.
	fresh func(context.Context) (rgWalkDirectory, error)
	// The walk this search makes, set before it starts (rgWalkPlan.readySparse).
	operands []rgWalkOperand
	options  rgWalkOptions
	walk     rgWalkSettings
	// Each worktree looked for, by its top in the workspace, nil for a directory that is none.
	worktrees map[string]*rgSparseWorktree
	// The unfetched files the walk was offered, by their path in the workspace.
	offered map[string]*rgSparseFile
	// The unfetched files this search reads, in its order, once the walk reached the first.
	prepared  bool
	wanted    []*rgSparseFile
	positions map[*rgSparseFile]int
	// Files that could not be fetched, the failures so far and the first one's reason.
	missedCount  int
	failureCount int
	reason       error
	// A sparse worktree that does not read, so its unfetched files are not known.
	refused error
}

// The root of a search over a workspace, its sparse worktrees' unfetched files among its own: the root fresh opens,
// which the returned one closes with every worktree it opened.
func rgSparseRoot(ctx context.Context, host rgSparseHost, settings *rgSparseSettings, query func() (*SearchQuery, error), fresh func(context.Context) (rgWalkDirectory, error)) (rgWalkDirectory, error) {
	root, err := fresh(ctx)
	if err != nil || host == nil || settings == nil {
		return root, err
	}
	search := &rgSparseSearch{
		host: host, settings: settings, query: query, fresh: fresh,
		worktrees: map[string]*rgSparseWorktree{}, offered: map[string]*rgSparseFile{}, positions: map[*rgSparseFile]int{},
	}
	return search.over(ctx, root, true), nil
}

// A search root's directory over held. The one that owns the search closes its worktrees.
func (self *rgSparseSearch) over(ctx context.Context, held rgWalkDirectory, owns bool) rgWalkDirectory {
	directory := &rgSparseDirectory{search: self, held: held, root: held, name: ".", owns: owns}
	if worktree := self.worktreeAt(ctx, "."); worktree != nil {
		directory.worktree, directory.path = worktree, worktree.inside
	}
	_, directory.links = held.(rgWalkLinkDirectory)
	return directory.offer()
}

// The search a plan's root belongs to, nil for a root that is no workspace's.
func rgSparseSearchOf(root rgWalkDirectory) *rgSparseSearch {
	switch directory := root.(type) {
	case *rgSparseDirectory:
		return directory.search
	case *rgSparseLinkDirectory:
		return directory.search
	}
	return nil
}

// Tells each workspace root's search the walk that is about to start.
func (self rgWalkPlan) readySparse(options rgWalkOptions, settings rgWalkSettings) {
	for source, root := range self.roots {
		search := rgSparseSearchOf(root)
		if search == nil {
			continue
		}
		search.options, search.walk = options, settings
		search.operands = nil
		for _, operand := range self.operands {
			if operand.source == source {
				operand.source = 0
				search.operands = append(search.operands, operand)
			}
		}
	}
}

// Says what the searches of the plan's workspace roots could not read.
func (self *harnessRgOutput) sparseNotices(plan rgWalkPlan) {
	for _, root := range plan.roots {
		if search := rgSparseSearchOf(root); search != nil {
			for _, notice := range search.notices() {
				self.diagnostic(true, notice)
			}
		}
	}
}

// What the search could not read, one line each.
func (self *rgSparseSearch) notices() []string {
	notices := []string{}
	if self.refused != nil {
		notices = append(notices, "[sidecar] a sparse clone here does not read, so only its files on disk were searched: "+self.refused.Error()+"\n")
	}
	if 0 < self.missedCount {
		subject := "files of a sparse clone are not fetched and were not read: "
		if self.missedCount == 1 {
			subject = "file of a sparse clone is not fetched and was not read: "
		}
		notices = append(notices, "[sidecar] "+rgCountText(self.missedCount)+" "+subject+self.reason.Error()+"\n")
	}
	return notices
}

// The sparse worktree whose top is name, nil for a directory that is none.
func (self *rgSparseSearch) worktreeAt(ctx context.Context, name string) *rgSparseWorktree {
	if worktree, seen := self.worktrees[name]; seen {
		return worktree
	}
	self.worktrees[name] = nil
	worktree, err := self.openWorktree(ctx, name)
	if err != nil {
		if self.refused == nil {
			self.refused = err
		}
		return nil
	}
	self.worktrees[name] = worktree
	return worktree
}

// Opens a sparse worktree and lists what its checkout left out.
func (self *rgSparseSearch) openWorktree(ctx context.Context, name string) (*rgSparseWorktree, error) {
	opened, err := self.host.open(ctx, name)
	if err != nil || opened == nil {
		return nil, err
	}
	repository, err := openGitSparseReader(opened.fileSystem, self.settings.Git)
	var index *GitIndex
	if err == nil && repository != nil {
		index, err = repository.worktree.ReadIndex()
	}
	if err != nil && repository != nil {
		err = errors.Join(err, repository.Close())
	}
	if err != nil || repository == nil {
		return nil, errors.Join(err, opened.close())
	}
	worktree := &rgSparseWorktree{
		rgSparseOpened: opened, repository: repository,
		files: map[string]*rgSparseFile{}, names: map[string]rgWalkEntry{}, directories: map[string][]rgWalkEntry{},
	}
	for _, entry := range index.Entries {
		worktree.add(entry)
	}
	return worktree, nil
}

// Lists one index entry the checkout left out, and the directories that lead to it.
func (self *rgSparseWorktree) add(entry *GitIndexEntry) {
	if !entry.Unwritten || entry.Stage != 0 || entry.Mode == EvsGitModeGitlink {
		return
	}
	// the workspace's own rules hold for a path no file of it stands at yet
	if held, err := harnessWorkspacePath("./" + entry.Path); err != nil || held != entry.Path {
		return
	}
	file := &rgSparseFile{worktree: self, path: entry.Path, oid: entry.Oid}
	if entry.Mode == EvsGitModeSymlink {
		file.mode = fs.ModeSymlink
	}
	self.files[entry.Path] = file
	switch path.Base(entry.Path) {
	case ".rgignore", ".ignore", ".gitignore":
		self.ignoreFiles = append(self.ignoreFiles, file)
	}
	mode := file.mode
	for name := entry.Path; name != "."; name = path.Dir(name) {
		if _, listed := self.names[name]; listed {
			return
		}
		held := rgWalkEntry{name: path.Base(name), mode: mode}
		self.names[name] = held
		self.directories[path.Dir(name)] = append(self.directories[path.Dir(name)], held)
		mode = fs.ModeDir
	}
}

// The unfetched file a visit reached, nil for one on disk; the index has said by then whether it can hold a match.
func (self *rgSparseSearch) visited(ctx context.Context, file rgWalkFile) *rgSparseFile {
	unfetched := self.offered[file.HeldPath]
	if unfetched == nil {
		return nil
	}
	self.prepare(ctx)
	return unfetched
}

// Lists the unfetched files the search reads, in its order, and asks the index about them.
func (self *rgSparseSearch) prepare(ctx context.Context) {
	if self.prepared {
		return
	}
	self.prepared = true
	root, err := self.fresh(ctx)
	if err != nil {
		return
	}
	plan := rgWalkPlan{roots: []rgWalkDirectory{self.over(ctx, root, false)}, operands: self.operands}
	defer plan.close()
	// what this walk meets the search's own walk reports
	plan.walk(ctx, self.options, self.walk, func(file rgWalkFile) bool {
		unfetched := self.offered[file.HeldPath]
		if unfetched == nil {
			return true
		}
		if _, listed := self.positions[unfetched]; !listed {
			self.positions[unfetched] = len(self.wanted)
			self.wanted = append(self.wanted, unfetched)
		}
		return true
	}, nil)
	if query, err := self.query(); err == nil && !query.Empty() {
		self.narrow(ctx, query)
	}
}

// Asks the index which of the wanted files can hold no match. A question that fails leaves its files to be read.
func (self *rgSparseSearch) narrow(ctx context.Context, query *SearchQuery) {
	type question struct {
		worktree *rgSparseWorktree
		paths    []string
	}
	questions := []*question{}
	var open *question
	byteCount := 0
	for _, file := range self.wanted {
		if file.look(); file.held {
			continue
		}
		if open == nil || open.worktree != file.worktree || max(1, self.settings.QuestionPathCount) <= len(open.paths) ||
			self.settings.QuestionByteCount < byteCount+len(file.path) {
			open, byteCount = &question{worktree: file.worktree}, 0
			questions = append(questions, open)
		}
		open.paths = append(open.paths, file.path)
		byteCount += len(file.path)
	}
	for _, asked := range questions {
		ruledOut, err := self.host.ruleOut(ctx, asked.worktree, query, asked.paths)
		if err != nil {
			return
		}
		for _, name := range ruledOut {
			if file := asked.worktree.files[name]; file != nil {
				file.ruledOut = true
			}
		}
	}
}

// The files the search reads after file, or the ignore files after an ignore file.
func (self *rgSparseSearch) following(file *rgSparseFile) []*rgSparseFile {
	if at, wanted := self.positions[file]; wanted {
		return self.wanted[at+1:]
	}
	if at := slices.Index(file.worktree.ignoreFiles, file); 0 <= at {
		return file.worktree.ignoreFiles[at+1:]
	}
	return nil
}

// Asks the host for the size of a file whose promise the worktree's own objects do not have, with those of the files
// the search reads after it, one question's worth. Each is asked for once.
func (self *rgSparseSearch) size(ctx context.Context, file *rgSparseFile) {
	if file.look(); file.held || file.sized {
		return
	}
	file.sized = true
	asked, paths, byteCount := []*rgSparseFile{file}, []string{file.path}, len(file.path)
	for _, next := range self.following(file) {
		if self.settings.QuestionPathCount <= len(asked) || next.worktree != file.worktree || self.settings.QuestionByteCount < byteCount+len(next.path) {
			break
		}
		if next.look(); next.held || next.sized || next.ruledOut || next.missed {
			continue
		}
		next.sized = true
		asked, paths = append(asked, next), append(paths, next.path)
		byteCount += len(next.path)
	}
	sizes, err := self.host.sizes(ctx, file.worktree, paths)
	if err != nil {
		return
	}
	for _, sized := range asked {
		sized.byteCount = sizes[sized.path]
	}
}

// The files one fetch brings with file, of those that follow it: up to the settings' count and bytes.
func (self *rgSparseSearch) batch(file *rgSparseFile, limit int64) []*rgSparseFile {
	batch := []*rgSparseFile{file}
	byteCount := file.byteCount
	for _, next := range self.following(file) {
		if self.settings.FetchFileCount <= len(batch) || next.worktree != file.worktree {
			break
		}
		if next.look(); next.held || next.ruledOut || next.missed || limit < 0 || uint64(limit) < next.byteCount {
			continue
		}
		if !next.sized {
			// past the last question for sizes: the next fetch asks for its own first
			break
		}
		if self.settings.FetchByteCount < byteCount+next.byteCount {
			break
		}
		batch = append(batch, next)
		byteCount += next.byteCount
	}
	return batch
}

// Reads an unfetched file of at most limit bytes, fetching its blob where the store does not hold it.
func (self *rgSparseSearch) read(ctx context.Context, file *rgSparseFile, limit int64) ([]byte, error) {
	if self.size(ctx, file); !file.held {
		if limit < 0 || uint64(limit) < file.byteCount {
			return nil, errRgWalkReadLimit
		}
		if err := self.fetch(ctx, file, limit); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !file.missed {
				file.missed = true
				self.missedCount += 1
			}
			return nil, errRgWalkWithheld
		}
	}
	kind, content, err := file.worktree.repository.objects.ReadGitObject(ctx, file.oid)
	if err != nil {
		return nil, err
	}
	if kind != evsGitBlobKind {
		return nil, fmt.Errorf("%w: a %s where a blob was named", ErrEvsGitObjectInvalid, kind)
	}
	if limit < int64(len(content)) {
		return nil, errRgWalkReadLimit
	}
	return content, nil
}

// Fetches a file's blob with the ones the search reads next, or alone where they fail together.
func (self *rgSparseSearch) fetch(ctx context.Context, file *rgSparseFile, limit int64) error {
	if file.missed || max(1, self.settings.FetchFailureCount) <= self.failureCount {
		return self.reason
	}
	objects := file.worktree.repository.objects
	bring := func(files []*rgSparseFile) error {
		paths := make([]string, 0, len(files))
		for _, next := range files {
			paths = append(paths, next.path)
		}
		err := self.host.fetch(ctx, file.worktree, paths)
		for _, next := range files {
			next.held = objects.Local(next.oid)
		}
		if err == nil && !file.held {
			err = errRgSparseUnfetched
		}
		return err
	}
	batch := self.batch(file, limit)
	err := bring(batch)
	if err != nil && 1 < len(batch) && !file.held && ctx.Err() == nil {
		// one file's own failure fails the round it came in
		err = bring(batch[:1])
	}
	if file.held {
		return nil
	}
	self.failureCount += 1
	if self.reason == nil {
		self.reason = err
	}
	return err
}

// Closes every worktree the search opened.
func (self *rgSparseSearch) close() {
	for _, worktree := range self.worktrees {
		if worktree != nil {
			worktree.repository.Close()
			worktree.close()
		}
	}
}
