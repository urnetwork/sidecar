//go:build !ios_extension && !sidecar_http

// What ur_bash says beside a script's own output (DESIGN-COMPUTE §31.5, §61.7; CO-267, CO-269). Standard output, standard
// error and the exit status are a real shell's to the byte, and these are members of the result beside them, each there
// only where it has something to say:
//
//	changed  the files of /evs that the script changed, from what stood there before it to what stands there after
//	         (harness_changed.go)
//	near     what stands near a search of the script that found nothing, where no search of it found anything
//	         (harness_near.go)
//	files    of the files that it read or named: the names of a table's columns where the script read rows of it and they
//	         aren't in the output, what sets files of one name or tables of the same columns apart, also from one that an
//	         earlier call of the run read, the version of a file that took lines out of it, what the folders hold that are
//	         all it printed, and what this run itself did to what isn't there (harness_run_memory.go)
//
// Most of it comes from what the script's own calls for files gave it. The little that is asked for besides, a version that
// the script wrote over without a look at it, older versions, the names in a folder, the tables that a listing named and the
// files whose names a search in vain went through, is opened within bounds and under a guard that opens no more than the script's own does, and that neither taints the run nor marks it: what would do either
// is left out (harnessQuietGuard).

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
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
	// How many files whose text an answer shows are looked at for their older versions, and how many lines it has on those.
	ShownCount int
	HintCount  int
	// How many tables that are alike are told apart, and how many names of a script's listings are looked at for them.
	AlikeCount  int
	ListedCount int
	// In how many folders it looks for what stands beside a new file, and how long all of it may take.
	FolderCount int
	Time        time.Duration
	// How many files a search by name in vain is followed into, and for how long.
	InsideCount int
	InsideTime  time.Duration
	// How many older versions of a file are compared with it, and how many it lists of what is gone or empty.
	OlderCount int
	GoneCount  int
	// How many folders that a script printed are looked into.
	HoldsCount int
	// How many versions of a file's history are listed.
	HistoryCount int
	// How many of its commands' own notes are told.
	SaidCount int
}

func DefaultHarnessShellNoteSettings() *HarnessShellNoteSettings {
	return &HarnessShellNoteSettings{HarnessNoteSettings: DefaultHarnessNoteSettings(), Near: DefaultHarnessNearSettings(),
		VainCount: 2, SearchCount: 20, ReadCount: 3, ShownCount: 10, HintCount: 2, AlikeCount: 6, ListedCount: 5000, FolderCount: 3, Time: 2 * time.Second,
		InsideCount: 200, InsideTime: time.Second, OlderCount: 4, GoneCount: 3, HoldsCount: 5, HistoryCount: 20, SaidCount: 10}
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
	// The agent that wrote it, nil for a person's own and where that wasn't asked.
	agentId *Id
	// It may hold a stranger's words, so nothing of it is said but numbers (harnessQuietLook.readOwn).
	isCounted bool
}

// A change that a command of a script couldn't make. The command is "" for a redirection.
type harnessShellFailed struct {
	command string
	names   []string
	reason  string
}

// What a script did to a path, all its saves together.
type harnessShellSave struct {
	place harnessShellPlace
	// The version that the first of them was made on, 0 for a file that wasn't there.
	base    uint64
	content []byte
	removed bool
	// It went into a working copy, of whose files no version is kept.
	isCopied bool
	// The network's version that base has the text of, where the first of them made that copy, 0 elsewhere.
	copiedFrom uint64
	// How many files the script had read before the last of them.
	readCount int
	// The versions that they made, in their order.
	made []harnessShellMade
}

// A version of a file that one save of a script made, the call for it counted from 1 among the script's saves.
type harnessShellMade struct {
	call    int
	version uint64
}

// The version that the first save after so many calls made, 0 for none that the network keeps.
func (self *harnessShellSave) madeAfter(callCount int) uint64 {
	at := slices.IndexFunc(self.made, func(made harnessShellMade) bool { return callCount < made.call })
	if at < 0 || self.isCopied {
		return 0
	}
	return self.made[at].version
}

// A file that sed -i left as it was, with its commands as the script has them and the patterns that they looked for.
type harnessShellUnchanged struct {
	name, commands string
	patterns       []string
}

// The version that the network keeps of what stood there, 0 for none.
func (self *harnessShellSave) keptVersion() uint64 {
	if self.isCopied {
		return 0
	}
	return self.base
}

// What a script's calls for files gave and what its commands said they do. Safe for concurrent use; a nil one notes nothing.
type harnessShellSeen struct {
	settings *HarnessShellNoteSettings
	// The run's live check of what the person hid.
	check func(text string) string

	stateLock sync.Mutex
	reads     []*harnessShellRead
	saves     []*harnessShellSave
	// How many calls saved something.
	saveCount int
	listed    []harnessShellPlace
	moves     [][2]string
	// The folders that the script's calls met, by what they are, and those that hold nothing.
	folders map[harnessShellPlace]bool
	empty   []harnessShellPlace
	// Those that it removed.
	goneFolders map[harnessShellPlace]bool
	// What the last save of each of these was to change, and was refused.
	refused map[harnessShellPlace]bool
	// Those that wait for a working copy, by the version that the script has read.
	uncopied map[harnessShellPlace]uint64
	// The files that sed -i left as they were, each with its replacements, and what it looked for in the first of them.
	unchanged []*harnessShellUnchanged
	// The places that its replacements left (harness_whole_numbers.go).
	left HarnessLeftNumbers
	// What there is to say of its searches for a number.
	inNumbers []string
	// How many commands ran and how many the script lists, where some didn't run.
	ranCount, listCount int
	unclosed            string
	// What its commands couldn't change.
	failed   []*harnessShellFailed
	replaced []*harnessShellReplaced
	vain     []*harnessNearSearch
	// Those that looked in one file alone, whether they found anything or not.
	single      []*harnessSingleSearch
	searchCount int
	// Whether one of them found something in a file, and by a name.
	hasFound, hasFoundName bool
	// All that ended in vain, for where they looked, and whether there were more than are counted.
	searched      []*harnessNearSearch
	isUncounted   bool
	keptByteCount int64
	// The older versions of files that it read, and the files that ur evs read gave it as they are.
	olderReads  []*harnessOlderRead
	openedNames []string
	// What commands of ur gave it to read.
	texts []*harnessReadText
	// What was said of its commands, each once, and how much more there was.
	said          []string
	moreSaidCount int
	// What it asked of its files (harness_change_heard.go).
	asks harnessShellAsks
	// Why a file may not be moved, "" for one that may (harness_day_place.go). Nil where nobody says.
	mayMove func(ctx context.Context, from string, to string) string
	// The tables that ur calc wrote (harness_calc_table.go).
	tables []*HarnessScriptTable
}

var _ HarnessScriptWatch = (*harnessShellSeen)(nil)

func (self *harnessShellSeen) noteList(in *ScriptPlace, reply *ScriptListReply) {
	if self == nil || reply == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if reply.Refusal == nil {
		self.noteFolderWithLock(in.shellPlace())
		if len(reply.Entries) == 0 && len(self.empty) < self.settings.GoneCount && !slices.Contains(self.empty, in.shellPlace()) {
			self.empty = append(self.empty, in.shellPlace())
		}
	}
	for _, entry := range reply.Entries {
		if entry.Folder && !entry.Generated {
			place := in.shellPlace()
			place.path = path.Join(in.Path, entry.Name)
			self.noteFolderWithLock(place)
		}
		if !entry.Folder && harnessIsTableName(entry.Name) && len(self.listed) < self.settings.ListedCount {
			place := in.shellPlace()
			place.path = path.Join(in.Path, entry.Name)
			if !slices.Contains(self.listed, place) {
				self.listed = append(self.listed, place)
			}
		}
	}
}

// text is what the Harness says of one of the script's commands, "" for nothing.
func (self *harnessShellSeen) noteSaid(text string) {
	text = strings.TrimSpace(text)
	if self == nil || text == "" {
		return
	}
	if self.check != nil {
		text = self.check(text)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case slices.Contains(self.said, text):
	case len(self.said) < self.settings.SaidCount:
		self.said = append(self.said, text)
	default:
		self.moreSaidCount += 1
	}
}

// What was said of its commands, in their order, for harnessOwnLines to mark.
func (self *harnessShellSeen) saidText() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lines := []string{}
	for _, text := range self.said {
		for line := range strings.SplitSeq(text, "\n") {
			lines = append(lines, strings.TrimPrefix(line, harnessOwnLinePrefix+" "))
		}
	}
	if 0 < self.moreSaidCount {
		lines = append(lines, fmt.Sprintf("%d more notes on the script's commands were left out", self.moreSaidCount))
	}
	return strings.Join(lines, "\n")
}

func (self *harnessShellSeen) noteFolderWithLock(place harnessShellPlace) {
	if self.folders == nil {
		self.folders = map[harnessShellPlace]bool{}
	}
	if len(self.folders) < self.settings.ListedCount {
		self.folders[place] = true
	}
}

func harnessIsTableName(name string) bool {
	return slices.Contains([]string{".csv", ".tsv", ".tab"}, strings.ToLower(path.Ext(name)))
}

func (self *harnessShellSeen) noteRead(in *ScriptReadParams, reply *ScriptReadReply) {
	if self == nil || reply == nil || reply.Version == nil || in.Offset != 0 || in.Older != 0 || scriptIsGitPath(in.Path) {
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
	if self == nil || reply == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if reply.Refusal != nil {
		if self.refused == nil {
			self.refused, self.uncopied = map[harnessShellPlace]bool{}, map[harnessShellPlace]uint64{}
		}
		for _, change := range in.Changes {
			place := harnessShellPlace{repoId: in.RepoId, path: change.Path}
			if self.refused[place] = true; reply.Refusal.Kind == ScriptUncopied {
				self.uncopied[place] = change.BaseVersion
			}
		}
		return
	}
	self.saveCount += 1
	for i, change := range in.Changes {
		place := harnessShellPlace{repoId: in.RepoId, path: change.Path}
		delete(self.refused, place)
		if change.Folder {
			if self.goneFolders == nil {
				self.goneFolders = map[harnessShellPlace]bool{}
			}
			self.goneFolders[place] = change.Remove
			continue
		}
		at := slices.IndexFunc(self.saves, func(save *harnessShellSave) bool { return save.place == place })
		if at < 0 {
			at = len(self.saves)
			self.saves = append(self.saves, &harnessShellSave{place: place, base: change.BaseVersion, copiedFrom: self.uncopied[place]})
		}
		delete(self.uncopied, place)
		save := self.saves[at]
		save.content, save.removed, save.isCopied, save.readCount = change.Content, change.Remove, reply.Copied, len(self.reads)
		if i < len(reply.Versions) && reply.Versions[i] != nil && !change.Remove {
			save.made = append(save.made, harnessShellMade{call: self.saveCount, version: reply.Versions[i].Version})
		}
	}
}

func (self *harnessShellSeen) Search(search *HarnessScriptSearch) HarnessScriptSearchWatch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.hasFound {
		return nil
	}
	for i, held := range self.vain {
		// one search to whoever reads its answer: find's -exec makes one for each file
		if held.goOn(search) {
			self.vain = slices.Delete(self.vain, i, i+1)
			return held
		}
	}
	if self.searchCount += 1; self.settings.SearchCount < self.searchCount {
		self.isUncounted = true
		return nil
	}
	return newHarnessNearSearch(search, self.settings.Near, self.check, func(search *harnessNearSearch, found bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if found && search.search.Names {
			// a find that met a name says nothing of the search behind it
			self.hasFoundName = true
		} else if found {
			self.hasFound = true
		} else if len(self.vain) < self.settings.VainCount {
			self.vain = append(self.vain, search)
		}
		if !found && !slices.Contains(self.searched, search) {
			self.searched = append(self.searched, search)
		}
		if count := search.fileCount - search.startCount; 0 < count && count <= min(len(search.names), self.settings.ReadCount) && !search.search.Names {
			for _, name := range search.names[len(search.names)-count:] {
				if len(self.single) < self.settings.ReadCount {
					self.single = append(self.single, &harnessSingleSearch{search: search.search, name: name})
				}
			}
		}
	})
}

// A search and one of the few files that it was in.
type harnessSingleSearch struct {
	search *HarnessScriptSearch
	name   string
}

func (self *harnessShellSeen) Moved(from string, to string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.moves = append(self.moves, [2]string{from, to})
}

func (self *harnessShellSeen) Unchanged(name string, commands string, patterns []string) {
	if self.left.takeName(name) {
		// told with the places that it left
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if (isEvsPlaceText(name) || harnessInShellFolder(name)) && len(self.unchanged) < self.settings.SearchCount {
		self.unchanged = append(self.unchanged, &harnessShellUnchanged{name: name, commands: commands, patterns: patterns})
	}
}

func (self *harnessShellSeen) Failed(command string, names []string, reason string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.failed) < self.settings.SearchCount && len(names) != 0 {
		self.failed = append(self.failed, &harnessShellFailed{command: command, names: names, reason: reason})
	}
}

func (self *harnessShellSeen) Skipped(ranCount int, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ranCount, self.listCount = ranCount, count
}

func (self *harnessShellSeen) Unclosed(mark string, line int, text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if text = harnessNoteLine(strings.TrimSpace(text), 0, self.settings.HarnessNoteSettings); text != "" {
		words := []rune(text)
		text = " before " + strconv.Quote(string(words[:min(len(words), 20)]))
	}
	self.unclosed = fmt.Sprintf("Nothing of the script ran: the %s%s in line %d is never closed", mark, text, line)
}

// What a script meant to do and didn't, that no command of it says.
func (self *harnessShellSeen) undoneWithLock(status int, stderr string, hasOwnChanges bool) []string {
	if self.unclosed != "" {
		return []string{self.unclosed}
	}
	lines := []string{}
	if strings.Contains(stderr, "missing argument to `-exec'") {
		lines = append(lines, `-exec needs its end, as in: find . -name '*.md' -exec wc -l {} \;`)
	}
	if skipped := self.listCount - self.ranCount; 0 < skipped && status != 0 && stderr != "" {
		line := fmt.Sprintf("%d of %d commands didn't run, since one before %s failed", skipped, self.listCount, map[bool]string{true: "it", false: "them"}[skipped == 1])
		if len(self.saves) == 0 && hasOwnChanges {
			line = "Nothing under /evs was changed: " + line
		} else if len(self.saves) == 0 {
			line = "Nothing was changed: " + line
		}
		lines = append(lines, line)
	}
	if len(self.saves) != 0 || hasOwnChanges {
		return lines
	}
	names, commands := []string{}, ""
	for i, one := range self.unchanged {
		if i == 0 {
			commands = one.commands
		} else if commands != one.commands {
			commands = ""
		}
		names = append(names, one.name)
	}
	if len(names) == 0 {
		return lines
	}
	which := harnessNoteNames(names, self.settings.HarnessNoteSettings)
	if 1 < len(names) {
		which = harnessCounted(len(names), "file", "files") + ", " + which + ","
	}
	if commands == "" {
		return append(lines, "Nothing was changed: sed left "+strings.TrimSuffix(which, ",")+" as it was")
	}
	return append(lines, "Nothing was changed: no line of "+which+" fits "+harnessNoteLine(commands, 0, self.settings.HarnessNoteSettings))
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
	stderr string
	status int
	// Whose script it is: what the agent wrote itself is no news to it.
	agentId Id
	// What the run did before this script.
	memory *harnessRunMemory
	// The agent's workspace as the script had it, nil for none.
	workspace *HarnessScriptWorkspace
	// Who makes a repository that the script missed.
	maker RepoMaker

	// What was read for searches by name.
	inside []*harnessShellRead
	// Whether it is told that a search found nothing.
	isInVain bool
	// The names in folders that were looked up.
	folderNames map[harnessShellPlace][]string
	// The answer is a read of its files, and shows them however little it gives of them.
	isOpened bool
	// What it printed, once that was asked for.
	printed *harnessPrinted
}

type harnessShellNotes struct {
	changed, near, files string
}

func (self *harnessShellNoter) notes(ctx context.Context) *harnessShellNotes {
	self.seen.stateLock.Lock()
	defer self.seen.stateLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, self.seen.settings.Time)
	defer cancel()
	notes := &harnessShellNotes{near: strings.TrimSpace(strings.Join(append(slices.Clone(self.seen.inNumbers), self.near(ctx)), "\n"))}
	// what isn't there is told by what the run did before
	files := append(self.gone(), self.holds(ctx)...)
	files = append(files, self.absentNames(ctx)...)
	// before what the script changed, which closes what it did after all
	self.failed(ctx)
	notes.changed = self.changedText(ctx)
	if read := self.filesRead(ctx); read != "" {
		files = append(files, read)
	}
	files = append(files, self.olderVersions(ctx)...)
	files = append(files, self.hints(ctx)...)
	files = append(files, self.calcTables(ctx)...)
	notes.files = strings.Join(files, "\n")
	for _, read := range self.seen.reads {
		self.memory.lookedIn(self.places.Path(read.place.repoId, ""))
	}
	self.readTexts()
	if self.isInVain {
		// last, since it may take the longest and matters the least
		notes.near = strings.TrimSpace(notes.near + "\n" + self.notSearched(ctx))
	}
	return notes
}

// What the script changed, all of it in one: files and folders, of /evs and of its own /tmp. The first line counts it, or says
// that nothing was changed where the script was there to change something (harness_change_heard.go).
func (self *harnessShellNoter) changedText(ctx context.Context) string {
	asks, settings := &self.seen.asks, self.seen.settings.HarnessNoteSettings
	changed, own := self.changed(ctx), self.changedInWorkspace()
	files := append(changed.changes, own.changes...)
	effects := asks.effects(files, func(name string) bool { return isEvsPlaceText(name) || self.workspace != nil })
	// a script goes on where a save is refused, and what it did to a folder by then wasn't kept
	refused, saved := []string{}, map[string]bool{}
	for place := range self.seen.refused {
		refused = append(refused, self.shown(place))
	}
	for place := range self.seen.goneFolders {
		saved[self.shown(place)] = !self.seen.refused[place]
	}
	effects = slices.DeleteFunc(effects, func(effect *harnessChange) bool {
		return isEvsPlaceText(effect.path) && !saved[effect.path] && slices.ContainsFunc(refused, func(name string) bool {
			return harnessIsWithin(name, effect.path) || effect.movedTo != "" && harnessIsWithin(name, effect.movedTo)
		})
	})
	files = slices.DeleteFunc(files, func(file *harnessChange) bool {
		// a new link isn't the file that it leads to
		return slices.ContainsFunc(effects, func(effect *harnessChange) bool { return effect.kind == harnessAskedLink && effect.path == file.path })
	})
	changes := append(files, effects...)
	undone := self.withAbsent(self.withMissed(ctx, self.seen.undoneWithLock(self.status, self.stderr, len(own.changes)+len(effects) != 0)))
	if len(changes) == 0 && len(asks.told) == 0 {
		return strings.Join(append(self.nothing(undone), own.after...), "\n")
	}
	lines := []string{}
	if text := harnessChangedTextWith(slices.Concat(self.leftNumbers(), undone, changed.notes), changes, self.stayedCount(), settings, self.seen.check); text != "" {
		lines = append(lines, text)
	}
	return strings.Join(slices.Concat(lines, asks.told, changed.after, own.after), "\n")
}

// undone of a script that changed nothing, that nothing was changed first, where it was there to change something.
func (self *harnessShellNoter) nothing(undone []string) []string {
	asks, left := &self.seen.asks, self.leftNumbers()
	for i, line := range undone {
		if strings.HasPrefix(line, "Nothing ") {
			return slices.Concat([]string{line}, left, slices.Delete(slices.Clone(undone), i, i+1))
		}
	}
	if len(left) != 0 {
		// "Left as it was: ..." says it already
		text := left[0]
		if _, places, ok := strings.Cut(text, ": "); ok && strings.HasPrefix(text, harnessLeftHead) {
			text = places
		}
		left[0] = "Nothing was changed: " + text
		return append(left, undone...)
	}
	isSaid := slices.ContainsFunc(self.seen.said, func(text string) bool {
		return strings.HasPrefix(strings.TrimPrefix(text, harnessOwnLinePrefix+" "), "Nothing was ")
	})
	if isSaid || !asks.isMeant() && len(self.seen.failed) == 0 {
		return undone
	}
	first := "Nothing was changed"
	if asks.isOther {
		// a command of ur did something that is no file here, and says so itself
		first = "No file was changed"
	}
	if why := self.whyNothing(); why != "" {
		first += ": " + why
	}
	return append([]string{first}, undone...)
}

// What a script changed in one of its two places.
type harnessShellChanged struct {
	changes []*harnessChange
	// What is to be known of the changes before each is told, and what after all of them.
	notes, after []string
}

// The names in a folder now, nil where they aren't known. It looks into few folders.
func (self *harnessShellNoter) namesIn(ctx context.Context, folder harnessShellPlace) []string {
	if folder.path == "." {
		folder.path = ""
	}
	names, ok := self.folderNames[folder]
	if ok {
		return names
	}
	if self.seen.settings.FolderCount+self.seen.settings.HoldsCount <= len(self.folderNames) {
		return nil
	}
	if self.folderNames == nil {
		self.folderNames = map[harnessShellPlace][]string{}
	}
	names = self.look.names(ctx, folder)
	self.folderNames[folder] = names
	return names
}

// The other names in a file's folder now, nil where they aren't known.
func (self *harnessShellNoter) beside(ctx context.Context, place harnessShellPlace) []string {
	folder := place
	folder.path = path.Dir(place.path)
	names := self.namesIn(ctx, folder)
	if names == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return name == path.Base(place.path) })
}

// The words of a line that may be a path, without the marks around them.
func harnessPathWords(line string) []string {
	words := strings.FieldsFunc(line, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("'\"`\u2018\u2019", r) })
	for i, word := range words {
		word = strings.TrimSuffix(strings.TrimSuffix(word, ":"), "/")
		for strings.HasPrefix(word, "./") || strings.HasPrefix(word, "../") {
			word = word[strings.IndexByte(word, '/')+1:]
		}
		words[i] = word
	}
	return words
}

// Whether a word of a command's is the file or the folder of this whole name, as it may be named from a folder above it.
func harnessIsPathOf(word string, name string) bool {
	return word != "" && word != "." && (word == name || strings.HasSuffix(name, "/"+word))
}

// What this run did to files that a command didn't find, and to folders that hold nothing.
func (self *harnessShellNoter) gone() []string {
	words := []string{}
	for line := range strings.Lines(self.stderr) {
		if strings.Contains(line, "No such file or directory") {
			words = append(words, harnessPathWords(strings.TrimSuffix(line, "\n"))...)
		}
	}
	lines := []string{}
	if len(words) != 0 {
		lines = self.memory.goneTexts(self.seen.settings.GoneCount, func(name string) bool {
			return slices.ContainsFunc(words, func(word string) bool { return harnessIsPathOf(word, name) })
		})
	}
	for _, folder := range self.seen.empty {
		if text := self.memory.emptiedText(self.shown(folder)); text != "" && len(self.seen.saves) == 0 {
			lines = append(lines, text)
		}
	}
	return lines
}

// What the folders hold, where a script printed folders alone, and those that a command wanted to read as files.
func (self *harnessShellNoter) holds(ctx context.Context) []string {
	words, isFolders := []string{}, true
	for line := range strings.Lines(self.stdout) {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "total ") {
			continue
		}
		words = append(words, line)
		if fields := strings.Fields(line); 8 < len(fields) && strings.HasPrefix(line, "d") {
			// ls -l
			words[len(words)-1] = strings.Join(fields[8:], " ")
		}
	}
	folderOf := func(word string) *harnessShellPlace {
		found := []harnessShellPlace{}
		for folder := range self.seen.folders {
			if harnessIsPathOf(strings.TrimPrefix(strings.TrimSuffix(word, "/"), "./"), self.shown(folder)) {
				found = append(found, folder)
			}
		}
		if len(found) != 1 {
			return nil
		}
		return &found[0]
	}
	folders := []harnessShellPlace{}
	if self.seen.settings.HoldsCount < len(words) {
		words = []string{}
	}
	for _, word := range words {
		if folder := folderOf(word); folder == nil {
			isFolders = false
		} else if !slices.Contains(folders, *folder) {
			folders = append(folders, *folder)
		}
	}
	if !isFolders {
		folders = []harnessShellPlace{}
	}
	for line := range strings.Lines(self.stderr) {
		if !strings.Contains(line, "Is a directory") && !strings.Contains(line, "is a directory") {
			continue
		}
		for _, word := range harnessPathWords(strings.TrimSuffix(line, "\n")) {
			if folder := folderOf(word); folder != nil && !slices.Contains(folders, *folder) && len(folders) < self.seen.settings.HoldsCount {
				folders = append(folders, *folder)
			}
		}
	}
	lines := []string{}
	for _, folder := range folders {
		name, names := self.shown(folder), self.namesIn(ctx, folder)
		switch {
		case names == nil:
		case len(names) == 0:
			if self.memory.emptiedText(name) == "" {
				lines = append(lines, harnessShownName(name)+" is empty")
			}
		default:
			lines = append(lines, harnessShownName(name)+" holds "+harnessHolds(names)+": "+harnessNoteNames(names, self.seen.settings.HarnessNoteSettings))
		}
	}
	return lines
}

// The person's words, "" where they aren't known.
func (self *harnessShellNoter) asked() string {
	if self.look == nil {
		return ""
	}
	return self.look.guard.call.agent.personWords()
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

// What stood where a save was made before it, nil for nothing that may be shown.
func (self *harnessShellNoter) stood(ctx context.Context, save *harnessShellSave) *string {
	return self.text(self.read(ctx, save.place, cmp.Or(save.copiedFrom, save.base)))
}

func (self *harnessShellNoter) text(read *harnessShellRead) *string {
	if read == nil {
		return nil
	}
	return self.seen.settings.text(read.content)
}

func (self *harnessShellNoter) changed(ctx context.Context) *harnessShellChanged {
	changes, settings := []*harnessChange{}, self.seen.settings
	saveOf := func(place harnessShellPlace) *harnessShellSave {
		if at := slices.IndexFunc(self.seen.saves, func(save *harnessShellSave) bool { return save.place == place }); 0 <= at {
			return self.seen.saves[at]
		}
		return nil
	}
	// where each file that is gone went, and the new files that are only those
	saveChanges, arrived := map[*harnessShellSave]*harnessChange{}, map[*harnessShellSave]bool{}
	for _, save := range self.seen.saves {
		if !save.removed || save.base == 0 {
			continue
		}
		change := &harnessChange{path: self.shown(save.place), stood: true, version: save.keptVersion(), removed: true}
		folder := save.place
		if folder.path = path.Dir(save.place.path); folder.path != "." {
			change.isFolderGone = self.seen.goneFolders[folder]
			if beside := self.beside(ctx, save.place); beside != nil && len(beside) == 0 {
				change.isLast = true
			}
		}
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
		change.movedTo, change.beside = self.shown(*place), self.beside(ctx, *place)
		change.dayNews = harnessNewNameDay(change.path, change.movedTo, self.stood(ctx, save))
		if target.base != 0 {
			continue
		}
		arrived[target] = true
		if before := self.stood(ctx, save); before != nil && *before != string(target.content) {
			saveChanges[target] = &harnessChange{path: change.movedTo, stood: true, before: before, after: settings.text(target.content)}
		}
	}
	sources := self.sourceTables()
	shown := []*harnessChange{}
	for _, save := range self.seen.saves {
		if change := saveChanges[save]; change != nil {
			changes = append(changes, change)
			continue
		}
		if save.removed || arrived[save] {
			// a file that the script itself made and took away is nobody's news
			continue
		}
		change := &harnessChange{path: self.shown(save.place), stood: save.base != 0, version: save.keptVersion(), after: settings.text(save.content), sources: sources,
			isGiven: func(line string) bool { return strings.Contains(self.script, strings.TrimSpace(line)) }}
		if change.stood {
			stood := cmp.Or(save.copiedFrom, save.base)
			read := self.read(ctx, save.place, stood)
			if read == nil {
				file := self.memory.file(change.path)
				read = self.look.readOwn(ctx, save.place, stood, file != nil && file.isEdited)
			}
			change.stoodAs(read, settings, self.look.guard.call.run.Tainted())
		} else {
			change.beside, change.readPaths, change.shared = self.beside(ctx, save.place), self.readBefore(save), self.sharedBefore(save)
			if len(change.readPaths) == 0 && ToolTableOf(save.place.path, save.content) != nil {
				change.tables = self.tablesBefore()
			}
		}
		if change.isRewritten() {
			change.beside = self.beside(ctx, save.place)
		}
		changes = append(changes, change)
	}
	for _, change := range changes {
		// what the run found, and not what it made of it since
		one := *change
		if file := self.memory.file(change.path); file != nil {
			if one.isOwn, one.origin = file.isMade, file.origin; file.version != 0 {
				one.version = file.version
			}
		}
		shown = append(shown, &one)
	}
	self.withNameForms(ctx, shown)
	self.memory.changed(changes)
	changed := &harnessShellChanged{changes: shown, notes: append(self.oddReplacements(), self.stillStands(ctx)...)}
	for _, save := range self.seen.saves {
		if save.keptVersion() != 0 && !save.removed && saveChanges[save] == nil && len(self.seen.saves) <= settings.ReadCount {
			back := &harnessHalfBack{look: self.look, place: save.place, name: self.shown(save.place), base: save.base, agentId: self.agentId, memory: self.memory, settings: settings}
			changed.after = append(changed.after, back.said(ctx, self.stood(ctx, save), settings.text(save.content))...)
		}
	}
	return changed
}

// What the script changed in the agent's own folder. A run that has read a stranger's words may have kept some there, which
// have no mark in this answer unless all of it has.
func (self *harnessShellNoter) changedInWorkspace() *harnessShellChanged {
	guard := self.look.guard
	changes, clones := self.workspace.changes(guard.contentTainted() || !guard.call.run.Tainted())
	named := func(name string) *harnessChange {
		if at := slices.IndexFunc(changes, func(change *harnessChange) bool { return change.path == name }); 0 <= at {
			return changes[at]
		}
		return nil
	}
	arrived := map[*harnessChange]bool{}
	for _, move := range self.seen.moves {
		// a file from /evs is told of where it left
		if change := named(self.seen.movedWithLock(move[1])); change != nil && isEvsPlaceText(move[0]) {
			arrived[change] = true
		}
	}
	for _, change := range changes {
		if !change.removed {
			continue
		}
		if at := self.seen.movedWithLock(change.path); at != change.path && !isEvsPlaceText(at) {
			if target := named(at); target != nil && !target.removed {
				change.movedTo = at
				if !target.stood && (change.before == nil || target.after == nil || *change.before == *target.after) {
					arrived[target] = true
				}
			}
		}
	}
	isNew := false
	changes = slices.DeleteFunc(changes, func(change *harnessChange) bool {
		isNew = isNew || !change.stood
		return arrived[change]
	})
	self.memory.changed(changes)
	sources := self.sourceTables()
	for _, change := range changes {
		change.sources = sources
		if held, ok := harnessShellPath(self.workspace.workspace, change.path); ok {
			self.memory.closeCloned(harnessPathInClone(self.workspace.workspace, held))
		}
	}
	lines := []string{}
	for _, clone := range clones {
		lines = append(lines, harnessShownName(clone)+" was a clone, and what wasn't pushed from it is gone with it")
	}
	if isNew && !self.memory.isTold("own folder") {
		lines = append(lines, harnessShellFolder+" is your own folder. Your person never sees it: what they asked for goes under "+evsPlaceRoot)
	}
	return &harnessShellChanged{changes: changes, after: lines}
}

// How many files the script read and left as they were.
func (self *harnessShellNoter) stayedCount() int {
	stayed := map[harnessShellPlace]bool{}
	for _, read := range self.seen.reads {
		stayed[read.place] = true
	}
	for _, save := range self.seen.saves {
		delete(stayed, save.place)
	}
	return len(stayed)
}

// The other files that a script had read before it saved one, a table with its rows and days.
func (self *harnessShellNoter) readBefore(save *harnessShellSave) []string {
	names, said, zone := []string{}, []string{}, harnessTimeZoneOf(self.look.network)
	for _, read := range self.seen.reads[:save.readCount] {
		if name := self.shown(read.place); read.place != save.place && !slices.Contains(names, name) {
			names = append(names, name)
			text := harnessShownName(name)
			if table := ToolTableOf(read.place.path, read.content); table != nil {
				text += harnessTableWords(harnessFileFacts(read, table, zone))
			}
			said = append(said, text)
		}
	}
	return said
}

// The tables that earlier calls of the run read.
func (self *harnessShellNoter) tablesBefore() []string {
	said := []string{}
	for _, table := range self.memory.tablesRead() {
		said = append(said, harnessShownName(table.name)+harnessTableWords(table.facts))
	}
	return said
}

// The rows and the days of a table in brackets, "" for none.
func harnessTableWords(facts [3]string) string {
	words := slices.DeleteFunc([]string{facts[0], facts[1]}, func(fact string) bool { return fact == "" })
	if len(words) == 0 {
		return ""
	}
	return " (" + strings.Join(words, ", ") + ")"
}

// How many rows or lines a file has, its days and when it was last changed.
func harnessFileFacts(read *harnessShellRead, table *ToolTable, zone *TimeZone) [3]string {
	facts := [3]string{}
	switch {
	case table == nil && read.content != nil:
		facts[0] = harnessCountedLines(string(read.content))
	case table == nil:
	case table.Header != "" || table.Headless:
		facts[0] = harnessCounted(len(table.Rows)-len(table.Repeated), "row", "rows")
	default:
		facts[0] = harnessCounted(len(table.Rows), "line", "lines")
	}
	if table != nil && table.FirstDay != "" {
		if facts[1] = table.FirstDay; table.LastDay != table.FirstDay {
			facts[1] += " to " + table.LastDay
		}
	}
	if at := read.version.TimeMillis; at != 0 {
		facts[2] = "last changed " + zone.DayText(at)
	}
	return facts
}

// Reads the files whose names a search in vain went through, within bounds, for what stands in them.
func (self *harnessShellNoter) lookInside(ctx context.Context, search *harnessNearSearch) {
	if !search.search.Names || search.isEnding || len(search.words) == 0 && !search.isDayForm {
		return
	}
	settings := self.seen.settings
	ctx, cancel := context.WithTimeout(ctx, settings.InsideTime)
	defer cancel()
	inside := search.lookInside()
	for i, name := range search.names {
		place := self.placeOf(name)
		if settings.InsideCount <= i || place == nil || inside.isFull || ctx.Err() != nil {
			search.unreadCount += 1
			continue
		}
		read := self.read(ctx, *place, 0)
		if read == nil {
			search.unreadCount += 1
			continue
		}
		if !utf8.Valid(read.content) {
			continue
		}
		inside.File(name)
		number := 0
		for line := range bytes.Lines(read.content) {
			number += 1
			inside.Line(number, line)
		}
		self.inside = append(self.inside, read)
	}
}

// What this run itself did to what a search looks for, which is nearer than any file: it replaced the words, or moved the
// file. It took them out of a file only where they are gone from it. A search that looked at no file found out nothing, and
// where that is since the place is locked, it is said.
func (self *harnessShellNoter) didItself(ctx context.Context, search *harnessNearSearch) string {
	settings := self.seen.settings
	for _, pattern := range search.search.Patterns {
		shown := strconv.Quote(harnessNoteLine(pattern, 0, settings.HarnessNoteSettings))
		if search.search.Names {
			fits := func(name string) bool {
				ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(path.Base(name)))
				return ok && err == nil && strings.Trim(pattern, "*?.") != "" && !search.isEnding
			}
			if lines := self.memory.goneTexts(settings.GoneCount, fits); len(lines) != 0 {
				return "No name fits " + shown + " there now.\n  " + strings.Join(lines, "\n  ")
			}
			continue
		}
		if search.fileCount == 0 {
			_, locked := self.look.repos(self.places)
			for _, name := range locked {
				if slices.ContainsFunc(search.search.Places, func(place string) bool { return harnessIsWithin(path.Clean(place), name) }) {
					return "Nothing was searched: " + harnessShownName(name) + " is locked, and only your person can open it"
				}
			}
			return ""
		}
		phrase := harnessPatternText(pattern, search.search)
		names := slices.DeleteFunc(self.memory.heldBefore(phrase), func(name string) bool {
			place := self.placeOf(name)
			if place == nil {
				return false
			}
			read := self.read(ctx, *place, 0)
			return read != nil && strings.Contains(strings.ToLower(string(read.content)), harnessPhrase(phrase))
		})
		if len(names) != 0 {
			return fmt.Sprintf("None of the %s searched holds %s now. This run took it out of %s: %s", harnessCounted(search.fileCount, "file", "files"), shown,
				harnessCounted(len(names), "file", "files"), harnessNoteNames(names, settings.HarnessNoteSettings))
		}
	}
	return ""
}

func (self *harnessShellNoter) near(ctx context.Context) string {
	if self.seen.hasFound {
		return ""
	}
	texts := []string{}
	for _, search := range self.seen.vain {
		if search.search.Names && self.seen.hasFoundName {
			continue
		}
		if text := self.didItself(ctx, search); text != "" {
			texts = append(texts, text)
			continue
		}
		self.lookInside(ctx, search)
		text := search.text(self.seen.settings.HarnessNoteSettings, func(name string, line int) string {
			place := self.placeOf(name)
			if place == nil {
				return ""
			}
			for _, read := range slices.Backward(slices.Concat(self.inside, self.seen.reads)) {
				if read.place == *place {
					return ToolTableHeaderOf(place.path, read.content, line)
				}
			}
			return ""
		})
		if text != "" {
			texts, self.isInVain = append(texts, text), self.isInVain || !search.isAnswered()
		}
	}
	return strings.Join(texts, "\n")
}

// What there is to know of the files that a script read and left as they are, and of the tables that it named.
func (self *harnessShellNoter) filesRead(ctx context.Context) string {
	type toldFile struct {
		name string
		// Nil for one that an earlier call read.
		read   *harnessShellRead
		table  *ToolTable
		header string
		facts  [3]string
		said   string
	}
	settings, zone := self.seen.settings, harnessTimeZoneOf(self.look.network)
	files := []*toldFile{}
	add := func(read *harnessShellRead) {
		file := &toldFile{name: self.shown(read.place), read: read, table: ToolTableOf(read.place.path, read.content)}
		if file.facts = harnessFileFacts(read, file.table, zone); file.table != nil {
			file.header = file.table.Header
		}
		files = append(files, file)
	}
	for _, read := range self.seen.reads {
		isOther := func(save *harnessShellSave) bool { return save.place == read.place }
		if !read.isCounted && !slices.ContainsFunc(self.seen.saves, isOther) && !slices.ContainsFunc(files, func(file *toldFile) bool { return file.name == self.shown(read.place) }) {
			add(read)
		}
	}
	readCount := len(files)
	for _, place := range self.alikeNames() {
		if slices.ContainsFunc(files, func(file *toldFile) bool { return file.name == self.shown(place) }) {
			continue
		}
		if read := self.read(ctx, place, 0); read != nil {
			add(read)
		}
	}
	hereCount := len(files)
	for _, table := range self.memory.tablesRead() {
		if !slices.ContainsFunc(files, func(file *toldFile) bool { return file.name == table.name }) {
			file := &toldFile{name: table.name, header: table.header, facts: table.facts}
			if table.isWhole {
				file.table = &ToolTable{Header: table.header, Columns: table.columns, Rows: table.rows}
			}
			files = append(files, file)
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
	// a list of names shows no rows, so that nobody has to know their columns yet
	isNamed := func(file *toldFile) bool {
		return slices.ContainsFunc(strings.Split(self.stdout, "\n"), func(line string) bool {
			return line == path.Base(file.name) || strings.HasSuffix(line, "/"+path.Base(file.name))
		})
	}
	tableCount := 0
	for _, file := range files[:hereCount] {
		if file.table != nil {
			tableCount += 1
		}
	}
	wantsColumns := func(file *toldFile) bool {
		if file.read == nil || file.table == nil || file.header == "" || printed[file.header] || self.stdout == "" {
			return false
		}
		return tableCount <= settings.ReadCount && !isNamed(file) || slices.ContainsFunc(harnessTextLines(string(file.read.content)), func(line string) bool {
			line = strings.TrimSpace(line)
			return line != "" && printed[line]
		})
	}
	// those that look alike, with one of this script's among them
	alike, isAlikeTo := []*toldFile{}, func(a *toldFile, b *toldFile) bool {
		return a != b && (path.Base(a.name) == path.Base(b.name) || a.header != "" && a.header == b.header)
	}
	for i, file := range files {
		others := files
		if hereCount <= i {
			others = files[:hereCount]
		}
		if len(alike) < settings.AlikeCount && slices.ContainsFunc(others, func(other *toldFile) bool { return isAlikeTo(file, other) }) {
			alike = append(alike, file)
		}
	}
	names := []string{}
	for _, file := range alike {
		names = append(names, file.name)
	}
	slices.Sort(names)
	if len(alike) != 0 && self.memory.isTold("alike\x00"+strings.Join(names, "\x00")) {
		// it is on all of them, and an answer that shows one says nothing of the others again
		alike = []*toldFile{}
	}
	for _, file := range alike {
		said := []string{}
		for i, fact := range file.facts {
			// what all of them share sets none apart, and what the script printed of one, as ur calc does, is known
			if fact != "" && !self.isPrinted(file.name, fact) && slices.ContainsFunc(alike, func(other *toldFile) bool { return other.facts[i] != fact }) {
				said = append(said, fact)
			}
		}
		file.said = strings.Join(said, ", ")
		if file.read != nil && len(alike) <= settings.ReadCount {
			if beside := self.beside(ctx, file.read.place); 0 < len(beside) && slices.ContainsFunc(alike, func(other *toldFile) bool { return path.Dir(other.name) != path.Dir(file.name) }) {
				file.said += ". In its folder: " + harnessNoteNames(beside, settings.HarnessNoteSettings)
			}
		}
		file.said = strings.TrimPrefix(file.said, ". ")
	}
	shared := ""
	if 1 < len(alike) && alike[0].header != "" && !slices.ContainsFunc(alike, func(file *toldFile) bool { return file.header != alike[0].header }) {
		shared = "the same columns"
		if slices.ContainsFunc(alike, wantsColumns) {
			shared += ", " + HarnessSanitizeLine(alike[0].header)
		}
		if len(alike) == 2 && alike[0].table != nil && alike[1].table != nil {
			shared += "; " + harnessSharedRows(alike[0].table, alike[1].table)
		}
	}
	for _, file := range files[:hereCount] {
		if wantsColumns(file) && (shared == "" || !slices.Contains(alike, file)) {
			if file.said != "" {
				file.said += "; "
			}
			file.said += "columns " + HarnessSanitizeLine(file.header)
		}
	}
	blocks, counts := [][]string{}, []int{}
	for _, file := range files {
		if file.said != "" {
			blocks, counts = append(blocks, []string{harnessShownName(file.name) + "  " + file.said}), append(counts, 1)
		}
	}
	if shared != "" {
		if slices.ContainsFunc(alike, func(file *toldFile) bool { return file.said != "" }) {
			shared = "  " + shared
		} else {
			// no line above names them
			shared = fmt.Sprintf("The %d tables have %s", len(alike), shared)
		}
		blocks, counts = append(blocks, []string{shared}), append(counts, 0)
	}
	drafts := []*harnessShellRead{}
	for _, file := range files[:readCount] {
		drafts = append(drafts, file.read)
	}
	for _, read := range self.seen.reads {
		if read.isCounted {
			drafts = append(drafts, read)
		}
	}
	for _, read := range drafts {
		if lines := self.draftLines(read); len(lines) != 0 {
			blocks, counts = append(blocks, lines), append(counts, 1)
		}
	}
	for _, file := range files[:hereCount] {
		if file.table != nil && self.memory.file(file.name) == nil {
			table := harnessTableToRemember(file.name, file.table, file.facts)
			// a later answer has no marks around it
			table.isCounted = self.look.guard.contentTainted()
			self.memory.read(table)
		}
	}
	return harnessNoteText(blocks, counts, settings.HarnessNoteSettings)
}

// What is odd about a table that the run itself wrote and reads now, which it may not have seen: in short the second time,
// where a header that is counted as a row says more than that there is none.
func (self *harnessShellNoter) draftLines(read *harnessShellRead) []string {
	name, settings := self.shown(read.place), self.seen.settings
	if self.memory.file(name) == nil {
		return []string{}
	}
	odd := (&harnessChange{path: name, after: settings.text(read.content), sources: self.sourceTables(), isCounted: read.isCounted}).tableLines(settings.HarnessNoteSettings)
	key, isShown := fmt.Sprintf("own\x00%s\x00%d", name, read.version.Version), self.isShown(read)
	form := self.memory.hintForm(key, isShown)
	if len(odd) == 0 || form == harnessHintKnown {
		return []string{}
	}
	if form == harnessHintAgain {
		odd = odd[len(odd)-1:]
	}
	self.memory.hinted(key, isShown)
	return append([]string{harnessShownName(name) + ", which this run wrote:"}, odd...)
}

// Whether the script's messages say a fact of a file by its name already: "/evs/boat/a.csv has 2 rows, 2024-08-09".
func (self *harnessShellNoter) isPrinted(name string, fact string) bool {
	for line := range strings.Lines(self.stderr) {
		for part := range strings.SplitSeq(line, "; ") {
			if _, said, ok := strings.Cut(part, harnessShownName(name)+" has "); ok && strings.Contains(" "+strings.TrimSpace(said)+",", " "+fact+",") {
				return true
			}
		}
	}
	return false
}

// What a line has to hold for a phrase to be in it, large and small letters aside, "" for one that is too short.
func harnessPhrase(text string) string {
	if text = strings.ToLower(strings.TrimSpace(text)); len(text) < 2 {
		return ""
	}
	return text
}

// The lines of an older version of a file that hold what a script looked for in it and in few others, and that are gone from
// it, with the heading that went with them.
func (self *harnessShellNoter) goneFrom(ctx context.Context) []*harnessFileHint {
	lines, settings := []*harnessFileHint{}, self.seen.settings
	for _, search := range self.seen.single {
		place := self.placeOf(search.name)
		if place == nil || place.ref != "" || self.memory.file(self.shown(*place)) != nil {
			// what the run itself took out is said another way
			continue
		}
		at := slices.IndexFunc(self.seen.reads, func(read *harnessShellRead) bool { return read.place == *place })
		if at < 0 || self.seen.reads[at].content == nil || self.seen.reads[at].version.Copied || len(search.search.Patterns) != 1 || search.search.Names {
			continue
		}
		newest, phrase := self.seen.reads[at], harnessPhrase(harnessPatternText(search.search.Patterns[0], search.search))
		if phrase == "" || self.memory.hintForm("gone\x00"+self.shown(*place)+"\x00"+phrase, false) != harnessHintNew {
			continue
		}
		standing := map[string]bool{}
		for _, line := range harnessTextLines(string(newest.content)) {
			standing[strings.TrimSpace(line)] = true
		}
		for version := newest.version.Version - 1; 0 < version && newest.version.Version-version <= uint64(settings.OlderCount); version -= 1 {
			older := self.look.version(ctx, *place, version, self.agentId, self.seen.check)
			if older.text == nil || older.isOwn {
				continue
			}
			gone, heading, part := []string{}, "", ""
			for _, line := range harnessTextLines(*older.text) {
				if line = strings.TrimSpace(line); strings.HasPrefix(line, "#") {
					heading = line
				}
				if !standing[line] && strings.Contains(harnessPhrase(line), phrase) {
					if gone = append(gone, line); len(gone) == 1 && heading != "" && heading != line && !standing[heading] {
						part = " in the part " + strconv.Quote(harnessNoteLine(heading, 0, settings.HarnessNoteSettings))
					}
				}
			}
			if len(gone) == 0 {
				continue
			}
			name, more := self.shown(*place), part
			if 1 < len(gone) {
				more += " and " + harnessCounted(len(gone)-1, "more line", "more lines")
			}
			lines = append(lines, &harnessFileHint{name: self.shown(*place), key: "gone\x00" + self.shown(*place) + "\x00" + phrase,
				text: fmt.Sprintf("Version %d of %s had %s%s, which isn't in it any more. That version: ur evs read %s --version %d", version, harnessShownName(name),
					strconv.Quote(harnessNoteLine(gone[0], 0, settings.HarnessNoteSettings)), more, harnessNoteWord(name), version)})
			break
		}
	}
	return lines
}

// How many rows two tables share.
func harnessSharedRows(a *ToolTable, b *ToolTable) string {
	rows, count := map[string]bool{}, 0
	for _, row := range a.Rows {
		rows[strings.Join(row, "\x00")] = true
	}
	for _, row := range b.Rows {
		if rows[strings.Join(row, "\x00")] {
			count += 1
		}
	}
	switch count {
	case 0:
		return "no row stands in both"
	case 1:
		return "1 row stands in both"
	}
	return strconv.Itoa(count) + " rows stand in both"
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
