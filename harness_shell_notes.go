//go:build !ios_extension && !sidecar_http

// What ur_bash says beside a script's own output (DESIGN-COMPUTE §31.5, §61.7; CO-267, CO-269). Standard output, standard
// error and the exit status are a real shell's to the byte, and these are members of the result beside them, each there
// only where it has something to say:
//
//	changed  the files of /evs that the script changed, from what stood there before it to what stands there after
//	         (harness_changed.go)
//	near     what stands near a search of the script that found nothing, where no search of it found anything
//	         (harness_near.go)
//	files    of the files that it read or named: the names of a table's columns where rows of it are in the output and they
//	         aren't, what sets tables of one name or of the same columns apart, and that a file has older versions
//
// All of it comes from what the script's own calls for files gave it. The little that is asked for besides, a version that
// the script wrote over without a look at it, the names in a folder and the tables that a listing named, is opened under a
// guard that opens no more than the script's own does, and that neither taints the run nor marks it: what would do either
// is left out (harnessQuietGuard).

package sidecar

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

type HarnessShellNoteSettings struct {
	*HarnessNoteSettings
	Near *HarnessNearSettings
	// How many searches that found nothing are answered, and how many a script may begin before the next ones aren't
	// counted.
	VainCount   int
	SearchCount int
	// How many files a script may have read for its tables and its older versions to be told of without a reason.
	ReadCount int
	// How many tables that are alike are told apart, and how many names of a script's listings are looked at for them.
	AlikeCount  int
	ListedCount int
	// In how many folders it looks for what stands beside a new file, and how long all of it may take.
	FolderCount int
	Time        time.Duration
}

func DefaultHarnessShellNoteSettings() *HarnessShellNoteSettings {
	return &HarnessShellNoteSettings{HarnessNoteSettings: DefaultHarnessNoteSettings(), Near: DefaultHarnessNearSettings(),
		VainCount: 2, SearchCount: 20, ReadCount: 3, AlikeCount: 6, ListedCount: 5000, FolderCount: 3, Time: 2 * time.Second}
}

// A file of a repo's ref, as a key.
type harnessShellPlace struct {
	repoId Id
	ref    string
	path   string
}

func (self *ScriptPlace) shellPlace() harnessShellPlace {
	return harnessShellPlace{repoId: self.RepoId, ref: self.Ref, path: self.Path}
}

// One version of a file that a script read.
type harnessShellRead struct {
	place   harnessShellPlace
	version *ScriptVersion
	// Nil for a file that isn't kept, as it was read in part or is large.
	content []byte
}

// What a script did to a path, all its saves together.
type harnessShellSave struct {
	place harnessShellPlace
	// The version that the first of them was made on, 0 for a file that wasn't there.
	base    uint64
	content []byte
	removed bool
	// How many files the script had read before the last of them.
	readCount int
}

// What a script's calls for files gave and what its commands said they do. Safe for concurrent use; a nil one notes nothing.
type harnessShellSeen struct {
	settings *HarnessShellNoteSettings
	// The run's live check of what the person hid.
	check func(text string) string

	stateLock     sync.Mutex
	reads         []*harnessShellRead
	saves         []*harnessShellSave
	listed        []harnessShellPlace
	moves         [][2]string
	vain          []*harnessNearSearch
	searchCount   int
	hasFound      bool
	keptByteCount int64
}

var _ HarnessScriptWatch = (*harnessShellSeen)(nil)

func (self *harnessShellSeen) noteList(in *ScriptPlace, reply *ScriptListReply) {
	if self == nil || reply == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range reply.Entries {
		if !entry.Folder && harnessIsTableName(entry.Name) && len(self.listed) < self.settings.ListedCount {
			place := in.shellPlace()
			place.path = path.Join(in.Path, entry.Name)
			if !slices.Contains(self.listed, place) {
				self.listed = append(self.listed, place)
			}
		}
	}
}

func harnessIsTableName(name string) bool {
	return slices.Contains([]string{".csv", ".tsv", ".tab"}, strings.ToLower(path.Ext(name)))
}

func (self *harnessShellSeen) noteRead(in *ScriptReadParams, reply *ScriptReadReply) {
	if self == nil || reply == nil || reply.Version == nil || in.Offset != 0 || scriptIsGitPath(in.Path) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	place := in.shellPlace()
	if self.readWithLock(place, reply.Version.Version) != nil {
		return
	}
	read := &harnessShellRead{place: place, version: reply.Version}
	if size := int64(len(reply.Content)); size == reply.Version.ByteCount && size <= self.settings.ContentByteCount && self.keptByteCount+size <= self.settings.KeepByteCount {
		read.content = append([]byte{}, reply.Content...)
		self.keptByteCount += size
	}
	self.reads = append(self.reads, read)
}

func (self *harnessShellSeen) readWithLock(place harnessShellPlace, version uint64) *harnessShellRead {
	at := slices.IndexFunc(self.reads, func(read *harnessShellRead) bool { return read.place == place && read.version.Version == version })
	if at < 0 {
		return nil
	}
	return self.reads[at]
}

func (self *harnessShellSeen) noteSave(in *ScriptSaveParams, reply *ScriptSaveReply) {
	if self == nil || reply == nil || reply.Refusal != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, change := range in.Changes {
		if change.Folder {
			continue
		}
		place := harnessShellPlace{repoId: in.RepoId, path: change.Path}
		at := slices.IndexFunc(self.saves, func(save *harnessShellSave) bool { return save.place == place })
		if at < 0 {
			at = len(self.saves)
			self.saves = append(self.saves, &harnessShellSave{place: place, base: change.BaseVersion})
		}
		save := self.saves[at]
		save.content, save.removed, save.readCount = change.Content, change.Remove, len(self.reads)
	}
}

func (self *harnessShellSeen) Search(search *HarnessScriptSearch) HarnessScriptSearchWatch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.searchCount += 1; self.hasFound || self.settings.SearchCount < self.searchCount {
		return nil
	}
	return newHarnessNearSearch(search, self.settings.Near, self.check, func(search *harnessNearSearch, found bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.hasFound = self.hasFound || found; !found && len(self.vain) < self.settings.VainCount {
			self.vain = append(self.vain, search)
		}
	})
}

func (self *harnessShellSeen) Moved(from string, to string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.moves = append(self.moves, [2]string{from, to})
}

// Where what stood at a path is now, by the moves of the script in their order, the path itself for one that it moved
// nowhere.
func (self *harnessShellSeen) movedWithLock(name string) string {
	for _, move := range self.moves {
		if name == move[0] {
			name = move[1]
		} else if rest, ok := strings.CutPrefix(name, strings.TrimSuffix(move[0], "/")+"/"); ok {
			name = path.Join(move[1], rest)
		}
	}
	return name
}

// What stands beside a script's output, made once it ended.
type harnessShellNoter struct {
	look   *harnessQuietLook
	places *EvsPlaces
	seen   *harnessShellSeen
	script string
	stdout string
}

type harnessShellNotes struct {
	changed, near, files string
}

func (self *harnessShellNoter) notes(ctx context.Context) *harnessShellNotes {
	self.seen.stateLock.Lock()
	defer self.seen.stateLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, self.seen.settings.Time)
	defer cancel()
	return &harnessShellNotes{changed: self.changed(ctx), near: self.near(), files: self.filesRead(ctx)}
}

func (self *harnessShellNoter) shown(place harnessShellPlace) string {
	return self.places.File(EvsPlace{RepoId: place.repoId, Ref: place.ref, Path: place.path})
}

// The place of a whole name as the script has it, nil for one that isn't in the network.
func (self *harnessShellNoter) placeOf(name string) *harnessShellPlace {
	if !isEvsPlaceText(name) {
		return nil
	}
	place, err := self.places.Place("", name)
	if err != nil || place.Path == "" {
		return nil
	}
	return &harnessShellPlace{repoId: place.RepoId, ref: place.Ref, path: place.Path}
}

// A file at a version, 0 for the newest, as the script read it or else as it is looked up. See harnessQuietLook.read.
func (self *harnessShellNoter) read(ctx context.Context, place harnessShellPlace, version uint64) *harnessShellRead {
	if read := self.seen.readWithLock(place, version); read != nil {
		if read.content == nil {
			return nil
		}
		return read
	}
	return self.look.read(ctx, place, version)
}

func (self *harnessShellNoter) text(read *harnessShellRead) *string {
	if read == nil {
		return nil
	}
	return self.seen.settings.text(read.content)
}

func (self *harnessShellNoter) changed(ctx context.Context) string {
	changes, folderCount, settings := []*harnessChange{}, 0, self.seen.settings
	saveOf := func(place harnessShellPlace) *harnessShellSave {
		if at := slices.IndexFunc(self.seen.saves, func(save *harnessShellSave) bool { return save.place == place }); 0 <= at {
			return self.seen.saves[at]
		}
		return nil
	}
	besideOf := func(place harnessShellPlace) []string {
		if folderCount += 1; settings.FolderCount < folderCount {
			return nil
		}
		return self.look.beside(ctx, place)
	}
	// where each file that is gone went, and the new files that are only those
	saveChanges, arrived := map[*harnessShellSave]*harnessChange{}, map[*harnessShellSave]bool{}
	for _, save := range self.seen.saves {
		if !save.removed || save.base == 0 {
			continue
		}
		change := &harnessChange{path: self.shown(save.place), stood: true, version: save.base, removed: true}
		saveChanges[save] = change
		at := self.seen.movedWithLock(change.path)
		if at == change.path {
			continue
		}
		place := self.placeOf(at)
		if place == nil {
			if change.movedTo, change.isOutside = at, true; isEvsPlaceText(at) {
				change.movedTo, change.isOutside = "", false
			}
			continue
		}
		target := saveOf(*place)
		if target == nil || target.removed {
			continue
		}
		change.movedTo, change.beside = self.shown(*place), besideOf(*place)
		if target.base != 0 {
			continue
		}
		arrived[target] = true
		if before := self.text(self.read(ctx, save.place, save.base)); before != nil && *before != string(target.content) {
			saveChanges[target] = &harnessChange{path: change.movedTo, stood: true, before: before, after: settings.text(target.content)}
		}
	}
	columns := []string{}
	for _, read := range self.seen.reads {
		if table := ToolTableOf(read.place.path, read.content); table != nil {
			columns = append(columns, table.Columns...)
		}
	}
	for _, save := range self.seen.saves {
		if change := saveChanges[save]; change != nil {
			changes = append(changes, change)
			continue
		}
		if save.removed || arrived[save] {
			// a file that the script itself made and took away is nobody's news
			continue
		}
		change := &harnessChange{path: self.shown(save.place), stood: save.base != 0, version: save.base, after: settings.text(save.content), columns: columns,
			isGiven: func(line string) bool { return strings.Contains(self.script, strings.TrimSpace(line)) }}
		if change.stood {
			change.before = self.text(self.read(ctx, save.place, save.base))
		} else {
			change.beside, change.readPaths = besideOf(save.place), self.readBefore(save)
		}
		changes = append(changes, change)
	}
	return harnessChangedText(changes, settings.HarnessNoteSettings, self.seen.check)
}

// The other files that a script had read before it saved one.
func (self *harnessShellNoter) readBefore(save *harnessShellSave) []string {
	names := []string{}
	for _, read := range self.seen.reads[:save.readCount] {
		if name := self.shown(read.place); read.place != save.place && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

func (self *harnessShellNoter) near() string {
	if self.seen.hasFound {
		return ""
	}
	texts := []string{}
	for _, search := range self.seen.vain {
		text := search.text(self.seen.settings.HarnessNoteSettings, func(name string, line int) string {
			place := self.placeOf(name)
			if place == nil {
				return ""
			}
			for _, read := range slices.Backward(self.seen.reads) {
				if read.place == *place {
					return ToolTableHeaderOf(place.path, read.content, line)
				}
			}
			return ""
		})
		if text != "" {
			texts = append(texts, text)
		}
	}
	return strings.Join(texts, "\n")
}

// What there is to know of the files that a script read and left as they are, and of the tables that it named.
func (self *harnessShellNoter) filesRead(ctx context.Context) string {
	type toldFile struct {
		read  *harnessShellRead
		table *ToolTable
		said  []string
	}
	settings := self.seen.settings
	files := []*toldFile{}
	add := func(read *harnessShellRead) {
		files = append(files, &toldFile{read: read, table: ToolTableOf(read.place.path, read.content)})
	}
	for _, read := range self.seen.reads {
		isOther := func(save *harnessShellSave) bool { return save.place == read.place }
		if !slices.ContainsFunc(self.seen.saves, isOther) && !slices.ContainsFunc(files, func(file *toldFile) bool { return file.read.place == read.place }) {
			add(read)
		}
	}
	readCount := len(files)
	for _, place := range self.alikeNames() {
		if slices.ContainsFunc(files, func(file *toldFile) bool { return file.read.place == place }) {
			continue
		}
		if read := self.read(ctx, place, 0); read != nil {
			add(read)
		}
	}
	printed := map[string]bool{}
	for line := range strings.Lines(self.stdout) {
		line = strings.TrimSpace(line)
		printed[line] = true
		// what grep and rg put before a line
		for i, letter := range line {
			if letter == ':' || letter == '-' {
				printed[line[i+1:]] = true
			}
		}
	}
	printsRow := func(read *harnessShellRead) bool {
		for line := range strings.Lines(string(read.content)) {
			if line = strings.TrimSpace(line); line != "" && printed[line] {
				return true
			}
		}
		return false
	}
	tables := []*toldFile{}
	for _, file := range files {
		if file.table != nil {
			tables = append(tables, file)
		}
	}
	isAlike := func(a *toldFile, b *toldFile) bool {
		return path.Dir(a.read.place.path) != path.Dir(b.read.place.path) || a.read.place.repoId != b.read.place.repoId
	}
	alikeCount := 0
	for i, file := range tables {
		alike := slices.ContainsFunc(tables, func(other *toldFile) bool {
			return isAlike(file, other) && (path.Base(file.read.place.path) == path.Base(other.read.place.path) || file.table.Header != "" && file.table.Header == other.table.Header)
		})
		if alike && alikeCount < settings.AlikeCount {
			alikeCount += 1
			if file.table.Header != "" || file.table.Headless {
				file.said = append(file.said, harnessCounted(len(file.table.Rows)-len(file.table.Repeated), "row", "rows"))
			} else {
				file.said = append(file.said, harnessCounted(len(file.table.Rows), "line", "lines"))
			}
			if file.table.FirstDay != "" {
				file.said = append(file.said, file.table.FirstDay+" to "+file.table.LastDay)
			}
			if at := file.read.version.TimeMillis; at != 0 {
				file.said = append(file.said, "last changed "+harnessNoteDay(at))
			}
		}
		if file.table.Header != "" && !printed[file.table.Header] && self.stdout != "" && (len(tables) <= settings.ReadCount || printsRow(file.read)) {
			if 0 < i && tables[i-1].table.Header == file.table.Header {
				file.said = append(file.said, "the same columns")
			} else {
				file.said = append(file.said, "columns "+HarnessSanitizeLine(file.table.Header))
			}
		}
	}
	if readCount <= settings.ReadCount {
		for _, file := range files[:readCount] {
			if version := file.read.version; 1 < version.Version {
				name := harnessNoteWord(self.shown(file.read.place))
				file.said = append(file.said, fmt.Sprintf("this is version %d, and the older ones: ur evs history %s", version.Version, name))
			}
		}
	}
	blocks, counts := [][]string{}, []int{}
	for _, file := range files {
		if 0 < len(file.said) {
			blocks, counts = append(blocks, []string{HarnessSanitizeLine(self.shown(file.read.place)) + "  " + strings.Join(file.said, "; ")}), append(counts, 1)
		}
	}
	return harnessNoteText(blocks, counts, settings.HarnessNoteSettings)
}

// The tables of one name in several folders that a script's listing printed, none where they are many.
func (self *harnessShellNoter) alikeNames() []harnessShellPlace {
	namePlaces := map[string][]harnessShellPlace{}
	for _, place := range self.seen.listed {
		name := path.Base(place.path)
		namePlaces[name] = append(namePlaces[name], place)
	}
	alike := []harnessShellPlace{}
	for _, place := range self.seen.listed {
		name := path.Base(place.path)
		if count := len(namePlaces[name]); 1 < count && count <= self.seen.settings.AlikeCount && count <= strings.Count(self.stdout, name) {
			alike = append(alike, place)
		}
	}
	if self.seen.settings.AlikeCount < len(alike) {
		return []harnessShellPlace{}
	}
	return alike
}

// The day of a time that is kept in milliseconds, in the network's zone.
func harnessNoteDay(millis int64) string {
	day, _, _ := strings.Cut(ToolMillisText(millis), "T")
	return day
}
