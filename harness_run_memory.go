//go:build !ios_extension && !sidecar_http

// What a run did to the files of the network and which tables it read, for what its later calls say (DESIGN-COMPUTE §31.5;
// CO-267): that a word it looks for is one it replaced itself, where a file is that it moved away, that a folder is empty
// since it emptied it, and that what it read two calls ago is another file of the same name.
//
//	from       ur_bash, evs_write and evs_delete, and through them write and edit on a path of the network
//	holds      names, counts, and the texts that a file held before the run first changed it, as the call could show them,
//	           within a bound. Of those only counts are ever said
//	until      the next run, or the end of the agent. It is in no record
//
// Safe for concurrent use; a nil one remembers nothing.

package sidecar

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
)

type harnessRunMemory struct {
	stateLock sync.Mutex
	// The files that the run changed, by the order of their first change.
	files []*harnessRemembered
	// The tables that it read and left as they are.
	tables []*harnessRememberedTable
	// What was said, and at which turn.
	said      map[string]int
	byteCount int64
	// The hints on one thing that were told, and whether beside the thing itself, and the versions that it read of a file
	// that weren't the newest, each with how often the run had changed the file by then (harness_file_hints.go).
	hints     map[string]bool
	olderRead map[string]map[uint64]int
	// What the prompt at hand left open, whether it tried a change, and whether it changed a file of the network
	// (harness_open_facts.go).
	open           []*harnessOpenChange
	standing       []*harnessOpenStanding
	isTried        bool
	isPlaceChanged bool
	// The files that the prompt wrote.
	written map[string]bool
	// The tables that ur calc made for it, and the files that it looked for in vain before the first (harness_calc_table.go).
	calcTables  []*harnessCalcTable
	soughtNames map[string]bool
	// The texts of several words that the prompt replaced, each with the files that it did so in (harness_replaced.go).
	replaced map[string]*harnessReplacedIn
	// The first repository that the person's words want and that wasn't there (harness_absent.go), "" for none.
	awaited string
	// Where the prompt has looked: each repository by its folder, and the person's mail, and the places where a search of it
	// found nothing (harness_unsearched.go).
	looked     map[string]bool
	vainPlaces []string
	// What the run read of files, mail and pages, each as far as it was shown it (harness_held_deletion.go).
	texts         []*harnessReadText
	textByteCount int
	// The files whose deletion waits for the person.
	heldNames map[string]bool
	// The turn at hand, nil in a memory of no agent's.
	turn func() int
	// The folders that its scripts made, as its shell keeps them, nil for none (harness_made_folders.go).
	folders HarnessScriptFolders
}

// A file that the run changed, by the name that every tool shows.
type harnessRemembered struct {
	name string
	// Neither it nor the file that was moved there stood before the run.
	isMade bool
	// What it was called before the run, for one that was moved here, "" for its own name.
	origin string
	// The version that stood then, 0 for none that is known, and what it held, nil where that isn't known or kept.
	version uint64
	before  *string
	isGone  bool
	movedTo string
	// The run changed what is in it, and how often it changed it or took it away.
	isEdited    bool
	changeCount int
}

type harnessRememberedTable struct {
	name   string
	header string
	// What it holds, as far as that is kept (harness_source_tables.go).
	columns []string
	rows    [][]string
	isWhole bool
	// Its rows, its days and its last change.
	facts [3]string
	// It may be a stranger's: its header is compared, and not said.
	isCounted bool
}

const (
	harnessRunMemoryByteCount  = 4 * 1024 * 1024
	harnessRunMemoryTableCount = 100
	harnessRunMemoryNameCount  = 10_000
)

// The memory of the agent's run at hand.
func (self *harnessAgent) runMemory(runId Id) *harnessRunMemory {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runDone == nil || self.runDoneRunId != runId {
		self.runDone, self.runDoneRunId = &harnessRunMemory{said: map[string]int{}, turn: self.shownTurn}, runId
	}
	return self.runDone
}

// Whether something was said in this run before, and that it is now.
func (self *harnessRunMemory) isTold(key string) bool { return self.toldAt(key) != 0 }

// At which turn something was said in this run before, 0 for not yet, and that it is now.
func (self *harnessRunMemory) toldAt(key string) int {
	if self == nil {
		return 0
	}
	turn := max(1, self.atTurn())
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if before := self.said[key]; before != 0 {
		return before
	}
	self.said[key] = turn
	return 0
}

func (self *harnessRunMemory) fileWithLock(name string) *harnessRemembered {
	if at := slices.IndexFunc(self.files, func(file *harnessRemembered) bool { return file.name == name }); 0 <= at {
		return self.files[at]
	}
	return nil
}

// What the run did to a file so far, nil for nothing.
func (self *harnessRunMemory) file(name string) *harnessRemembered {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if file := self.fileWithLock(name); file != nil {
		held := *file
		return &held
	}
	return nil
}

// Remembers what a call changed.
func (self *harnessRunMemory) changed(changes []*harnessChange) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, change := range changes {
		self.closeWithLock(change)
		self.tables = slices.DeleteFunc(self.tables, func(table *harnessRememberedTable) bool { return table.name == change.path })
		file := self.fileWithLock(change.path)
		if file == nil {
			if harnessRunMemoryNameCount <= len(self.files) {
				continue
			}
			file = &harnessRemembered{name: change.path, isMade: !change.stood, version: change.version}
			if change.before != nil && self.byteCount+int64(len(*change.before)) <= harnessRunMemoryByteCount {
				file.before = change.before
				self.byteCount += int64(len(*change.before))
			}
			self.files = append(self.files, file)
		}
		file.isGone, file.movedTo = change.removed, change.movedTo
		file.isEdited, file.changeCount = file.isEdited || !change.removed, file.changeCount+1
		if !change.removed {
			if self.written == nil {
				self.written = map[string]bool{}
			}
			self.written[change.path] = true
		}
		if change.movedTo != "" && !change.isOutside {
			target := self.fileWithLock(change.movedTo)
			if target == nil {
				target = &harnessRemembered{name: change.movedTo, isMade: true}
				self.files = append(self.files, target)
			}
			if target.isMade && !file.isMade {
				// whose it is goes with it, and where it was
				target.isMade, target.version, target.origin = false, file.version, cmp.Or(file.origin, file.name)
			}
			target.isGone = false
		}
	}
}

// Remembers a table that a call read.
func (self *harnessRunMemory) read(table *harnessRememberedTable) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tables = slices.DeleteFunc(self.tables, func(held *harnessRememberedTable) bool { return held.name == table.name })
	if len(self.tables) < harnessRunMemoryTableCount {
		self.tables = append(self.tables, table)
	}
}

func (self *harnessRunMemory) tablesRead() []*harnessRememberedTable {
	if self == nil {
		return []*harnessRememberedTable{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.tables)
}

// The files whose text held phrase before the run changed them, large and small letters aside.
func (self *harnessRunMemory) heldBefore(phrase string) []string {
	names := []string{}
	if phrase = harnessPhrase(phrase); self == nil || phrase == "" {
		return names
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, file := range self.files {
		if file.before != nil && strings.Contains(strings.ToLower(*file.before), phrase) {
			names = append(names, file.name)
		}
	}
	return names
}

// What the run did to a file that isn't there, "" where that wasn't it.
func (self *harnessRunMemory) goneText(name string) string {
	file := self.file(name)
	if file == nil || !file.isGone {
		return ""
	}
	switch name = harnessShownName(file.name); {
	case file.movedTo != "":
		return name + " was moved by this run to " + harnessShownName(file.movedTo)
	case file.isMade || file.version == 0:
		return name + " was deleted by this run"
	case file.origin != "":
		return fmt.Sprintf("%s was deleted by this run. It was %s before, and version %d of that is kept: ur evs read %s --version %d", name, harnessShownName(file.origin), file.version,
			harnessNoteWord(file.origin), file.version)
	}
	return fmt.Sprintf("%s was deleted by this run. Version %d of it is kept: ur evs read %s --version %d", name, file.version, harnessNoteWord(file.name), file.version)
}

// How many files of the person's the run moved and how many it deleted, as they stand now.
func (self *harnessRunMemory) goneCounts() (movedCount int, deletedCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, file := range self.files {
		switch {
		case !file.isGone || file.isMade:
		case file.movedTo == "":
			deletedCount += 1
		case file.origin == "":
			// a file that was moved twice is one
			movedCount += 1
		}
	}
	return movedCount, deletedCount
}

// The files that the run moved or deleted and that fits holds for, each with what became of it.
func (self *harnessRunMemory) goneTexts(most int, fits func(name string) bool) []string {
	if self == nil {
		return []string{}
	}
	names := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		names := []string{}
		for _, file := range self.files {
			if file.isGone && fits(file.name) {
				names = append(names, file.name)
			}
		}
		return names
	}()
	texts := []string{}
	for _, name := range names[:min(len(names), most)] {
		texts = append(texts, self.goneText(name))
	}
	if most < len(names) {
		texts = append(texts, fmt.Sprintf("and %d more", len(names)-most))
	}
	return texts
}

// Why a folder is empty, "" where this run took nothing out of it.
func (self *harnessRunMemory) emptiedText(folder string) string {
	if self == nil {
		return ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	movedCount, deletedCount := 0, 0
	for _, file := range self.files {
		switch {
		case !file.isGone || path.Dir(file.name) != folder:
		case file.movedTo != "":
			movedCount += 1
		default:
			deletedCount += 1
		}
	}
	said := []string{}
	if 0 < movedCount {
		said = append(said, "moved "+harnessCounted(movedCount, "file", "files")+" out of it")
	}
	if 0 < deletedCount {
		said = append(said, "deleted "+harnessCounted(deletedCount, "file", "files")+" of it")
	}
	if len(said) == 0 {
		return ""
	}
	return harnessShownName(folder) + " is empty. This run " + strings.Join(said, " and ")
}
