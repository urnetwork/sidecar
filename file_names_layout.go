//go:build !ios_extension && !sidecar_http

// A folder's names laid out for finding and kept while nothing changes (§39.21). A find passes over one mask of
// characters a name, and reads only the names that could match, so its time follows what matches rather than how many
// names are held. A layout never changes once made. What changed since is laid out on its own, beside it.
package sidecar

import (
	"maps"
	"path"
	"strings"
)

// One laid out set of names. The columns share an index, so the pass over the masks reads nothing else.
type fileNamesLayout struct {
	rows  []*fileCandidate
	masks []uint64
	tags  []uint16
	// Every row's folded names one after the other, and where each row's end. A pass reads them in order, where the
	// rows and their own names stand all over the memory.
	texts []byte
	ends  []int
	// The place in folders of the large ignored folder a row is in, or is, and -1 for every other row.
	inside  []int32
	folders []*fileIgnoredFolder
	places  map[string]int32
	// The ignore rules the rows were judged by, as workspaceNames counts their changes.
	rules uint64
}

// An ignored folder with more entries than a find looks at one by one. It is found by its own name.
type fileIgnoredFolder struct {
	row *fileCandidate
	// The files at any depth below it.
	fileCount int
}

// One source of names a find passes over, with the authority its results open under.
type fileNameSet struct {
	scope fileScope
	// What a result's path starts with, before its name.
	prefix string
	// What else the path of a name in the set starts with where it is written otherwise: a repo's addresses.
	otherRoots []string
	// Only the names below this folder, named from it. Empty for every name.
	under string
	// The folder or repo the search is made from, whose names come first within a tier.
	own bool
	// Refuses a result's whole path, so that it neither shows nor counts. Nil refuses none.
	deny    func(name string) bool
	layouts []*fileNamesLayout
	// Names the first layout holds as they were before a change.
	changed map[string]bool
}

// The bit of each letter and digit a folded name holds. Other scripts share the bits that are left, so a mask can
// pass a name that does not match and never holds back one that does.
func fileNameMask(folded string) uint64 {
	var mask uint64
	for i := 0; i < len(folded); i++ {
		switch at := folded[i]; {
		case 'a' <= at && at <= 'z':
			mask |= 1 << (at - 'a')
		case '0' <= at && at <= '9':
			mask |= 1 << (26 + at - '0')
		case at != ' ':
			mask |= 1 << (36 + at%28)
		}
	}
	return mask
}

// A short print of a file's id, by which a pass skips the rows no session linked.
func fileNameTag(id Id) uint16 {
	return uint16(id[0])<<8 | uint16(id[1])
}

// Appends one row. The mask and the text cover the names the file had before, so an old name is found by the same pass.
func (self *fileNamesLayout) add(row *fileCandidate, folder int32) {
	mask := fileNameMask(row.folded.full)
	self.texts = append(self.texts, row.folded.full...)
	// a name alone is nearly always the end of the whole, and its stem the start of the name
	if !strings.HasSuffix(row.folded.full, row.folded.base) || !strings.HasPrefix(row.folded.base, row.folded.stem) {
		self.texts = append(append(append(append(self.texts, '\n'), row.folded.base...), '\n'), row.folded.stem...)
	}
	for _, former := range row.file.Former {
		folded := fileFold(former)
		mask |= fileNameMask(folded)
		self.texts = append(append(self.texts, '\n'), folded...)
	}
	self.rows = append(self.rows, row)
	self.masks = append(self.masks, mask)
	self.ends = append(self.ends, len(self.texts))
	self.tags = append(self.tags, fileNameTag(row.file.FileId))
	self.inside = append(self.inside, folder)
}

// The folded names of one row.
func (self *fileNamesLayout) text(at int) []byte {
	from := 0
	if 0 < at {
		from = self.ends[at-1]
	}
	return self.texts[from:self.ends[at]]
}

// Judges each directory by the ignore files held for it and for those above it. Nothing here reads the host.
type fileIgnoreScopes struct {
	ignores  map[string][]byte
	gitRoots map[string]bool
	scopes   map[string]rgWalkIgnore
	ignored  map[string]string
}

// The rules are the caller's, who holds their lock or owns the copy for as long as it asks.
func newFileIgnoreScopes(ignores map[string][]byte, gitRoots map[string]bool) *fileIgnoreScopes {
	return &fileIgnoreScopes{ignores: ignores, gitRoots: gitRoots, scopes: map[string]rgWalkIgnore{}, ignored: map[string]string{}}
}

// The rules in force in dir. Each directory keeps its own scope, as rg's walk does.
func (self *fileIgnoreScopes) enter(dir string) rgWalkIgnore {
	if held, ok := self.scopes[dir]; ok {
		return held
	}
	files := rgWalkIgnoreFiles{Ignore: self.ignores[path.Join(dir, ".ignore")], RgIgnore: self.ignores[path.Join(dir, ".rgignore")], GitIgnore: self.ignores[path.Join(dir, ".gitignore")], GitRoot: self.gitRoots[dir]}
	if dir == "." {
		scope, _ := newRgWalkIgnore(false, files, nil)
		self.scopes[dir] = scope
		return scope
	}
	parent := path.Dir(dir)
	scope := self.enter(parent)
	if self.ignored[parent] != "" {
		self.ignored[dir] = self.ignored[parent]
	} else if scope.match(path.Base(dir), true) == rgWalkIgnoreExclude {
		self.ignored[dir] = dir
	}
	scope, _ = scope.enter(path.Base(dir), files, nil)
	self.scopes[dir] = scope
	return scope
}

// The topmost ignored folder that dir is or is in, empty where none is.
func (self *fileIgnoreScopes) folder(dir string) string {
	self.enter(dir)
	return self.ignored[dir]
}

// The row as a find ranks it. The held row is shared, never changed.
func (self *fileIgnoreScopes) judged(row *fileCandidate) *fileCandidate {
	name := row.file.Path
	parent := path.Dir(name)
	if self.folder(parent) == "" && self.scopes[parent].match(path.Base(name), row.file.Kind == "folder") != rgWalkIgnoreExclude {
		return row
	}
	file := *row.file
	file.Ignored = true
	judged := *row
	judged.file = &file
	return &judged
}

// Lays out every held name once. An ignored folder past IgnoredEntryCount keeps its rows, marked, so that a find can
// say the folder holds a match without listing what is in it.
func newFileNamesLayout(paths map[string]*fileCandidate, scopes *fileIgnoreScopes, settings *FileFindSettings) *fileNamesLayout {
	layout := &fileNamesLayout{places: map[string]int32{}}
	entries, files := map[string]int{}, map[string]int{}
	textByteCount := 0
	for name, row := range paths {
		textByteCount += len(row.folded.full)
		if folder := scopes.folder(path.Dir(name)); folder != "" {
			entries[folder]++
			if row.file.Kind != "folder" {
				files[folder]++
			}
		}
	}
	for folder, count := range entries {
		if settings.IgnoredEntryCount < count && paths[folder] != nil {
			layout.places[folder] = int32(len(layout.folders))
			layout.folders = append(layout.folders, &fileIgnoredFolder{row: scopes.judged(paths[folder]), fileCount: files[folder]})
		}
	}
	layout.rows = make([]*fileCandidate, 0, len(paths))
	layout.masks = make([]uint64, 0, len(paths))
	layout.texts = make([]byte, 0, textByteCount)
	layout.ends = make([]int, 0, len(paths))
	layout.tags = make([]uint16, 0, len(paths))
	layout.inside = make([]int32, 0, len(paths))
	for _, row := range paths {
		layout.add(scopes.judged(row), layout.placeOf(row.file.Path, scopes))
	}
	return layout
}

// The large ignored folder that name is or is in, -1 for none.
func (self *fileNamesLayout) placeOf(name string, scopes *fileIgnoreScopes) int32 {
	if place, ok := self.places[name]; ok {
		return place
	}
	if place, ok := self.places[scopes.folder(path.Dir(name))]; ok {
		return place
	}
	return -1
}

// Names a repo or a test supplies, which hold no ignored folder of their own.
func newFileNameSet(scope fileScope, prefix string, rows ...*fileCandidate) *fileNameSet {
	layout := &fileNamesLayout{}
	for _, row := range rows {
		layout.add(row, -1)
	}
	return &fileNameSet{scope: scope, prefix: prefix, layouts: []*fileNamesLayout{layout}}
}

// Visits each name the set holds now, whatever folder a find of it is under.
func (self *fileNameSet) current(visit func(row *fileCandidate)) {
	for at, layout := range self.layouts {
		for _, row := range layout.rows {
			if at != 0 || !self.changed[row.file.Path] {
				visit(row)
			}
		}
	}
}

// How many names the set holds, before any of them is judged.
func (self *fileNameSet) rowCount() int {
	count := 0
	for _, layout := range self.layouts {
		count += len(layout.rows)
	}
	return count
}

// A find on an explicit path in an ignored folder lists what is in it.
func (self *fileNameSet) opens(folder string) bool {
	return self.under == folder || strings.HasPrefix(self.under, folder+"/")
}

// The path of a name in the set, seen from the folder the find is under. False where it is not below that folder.
func (self *fileNameSet) relative(name string) (string, bool) {
	if self.under == "" {
		return name, true
	}
	if len(name) <= len(self.under) || name[len(self.under)] != '/' || !strings.HasPrefix(name, self.under) {
		return "", false
	}
	return name[len(self.under)+1:], true
}

// The whole path of a name in the set, whatever folder the find is under.
func (self *fileNameSet) full(name string) string {
	if self.under == "" {
		return self.prefix + name
	}
	return strings.TrimSuffix(self.prefix, self.under+"/") + name
}

// Records a change for the next find. The caller holds stateLock and has made the change, or makes it before it
// lets go. A changed ignore file can move any name in or out of an ignored folder, so it asks for a new layout.
func (self *workspaceNames) changedWithLock(name string) {
	switch path.Base(name) {
	case ".ignore", ".rgignore", ".gitignore":
		self.rules++
	}
	if self.layout == nil && !self.laying {
		return
	}
	if self.changed == nil {
		self.changed = map[string]bool{}
	}
	self.changed[name] = true
}

// The names as they are now. A find that follows a few changes lays out those alone, and one that follows many
// lays out everything, once, for the finds after it as well.
func (self *workspaceNames) findSet(settings *FileFindSettings) *fileNameSet {
	self.layoutLock.Lock()
	defer self.layoutLock.Unlock()
	self.stateLock.Lock()
	if self.layout == nil || self.layout.rules != self.rules || max(settings.ChangedNameCount, len(self.layout.rows)/16) < len(self.changed) {
		paths, scopes, rules := maps.Clone(self.paths), newFileIgnoreScopes(maps.Clone(self.ignores), maps.Clone(self.gitRoots)), self.rules
		self.layout, self.changed, self.laying = nil, nil, true
		self.stateLock.Unlock()
		// The names stay writable meanwhile. What a writer changes is in changed when the lock is taken again.
		layout := newFileNamesLayout(paths, scopes, settings)
		layout.rules = rules
		self.stateLock.Lock()
		self.layout, self.laying = layout, false
	}
	defer self.stateLock.Unlock()
	where := uint32(2)
	if self.enclave {
		where = 4
	}
	set := &fileNameSet{scope: fileScope{where: where, deviceId: self.deviceId}, layouts: []*fileNamesLayout{self.layout}}
	if len(self.changed) == 0 {
		return set
	}
	set.changed = maps.Clone(self.changed)
	recent := &fileNamesLayout{folders: self.layout.folders, places: self.layout.places}
	scopes := newFileIgnoreScopes(self.ignores, self.gitRoots)
	for name := range self.changed {
		if row := self.paths[name]; row != nil {
			recent.add(scopes.judged(row), recent.placeOf(name, scopes))
		}
	}
	set.layouts = append(set.layouts, recent)
	return set
}

// The names below held, which must be a folder the names hold.
func (self *workspaceNames) findSetUnder(held string, settings *FileFindSettings) (*fileNameSet, bool) {
	if held != "." {
		self.stateLock.Lock()
		parent := self.paths[held]
		self.stateLock.Unlock()
		if parent == nil || parent.file.Kind != "folder" {
			return nil, false
		}
	}
	set := self.findSet(settings)
	if held != "." {
		set.under = held
	}
	return set, true
}
