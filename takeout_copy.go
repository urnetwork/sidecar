//go:build !sidecar_http && !ios_extension

// The copy itself (takeout_run.go): rounds of a sweep and a pass over the same walk.
//
//	sweep   compares what the copy has with what the network holds. What is gone or changed there is taken away, an
//	        archive with it that has such a thing, and what is missing is counted. A sweep that misses nothing is the end,
//	        so what was removed or erased while a long copy ran isn't in it
//	pass    copies what is missing, in batches that the journal names first
//	rounds  after takeoutRoundCount of them a sweep only settles: what is gone or was erased goes, and what changed or came
//	        meanwhile stays as it was copied, since a network that people work in never stands still. One round alone where
//	        the place can't remove a file, as a browser's downloads
//	tables  what says something of many things never settles: an older table of logins or messages has those that were
//	        removed since. A last pass writes the ones that changed, and nothing else. Where it comes to something that an
//	        archive has and the network no longer does, another sweep takes that archive away
//	unread  a thing that answers with an error is tried a few times and then said in the index. The copy goes on. One that
//	        was erased is left out without a word, as everywhere
//	unknown what lies in a part, a repository or a folder that can't be read is neither gone nor there: what was copied of
//	        it stays, and the copy says that it isn't whole
//
// Nothing here changes the network.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	takeoutRoundCount     = 3
	takeoutMostRoundCount = 10
	// What a kill can cost a folder's copy at most, beside one thing.
	takeoutBatchByteCount = 64 * 1024 * 1024
)

// The copy's own folder in the picked one.
type takeoutFolder struct {
	folder StorageFolder
	name   string
}

// Creates a file inside this subfolder of the copy.
func (self *takeoutFolder) CreateFile(name string) (StorageFolderWriter, error) {
	return self.folder.CreateFile(self.name + "/" + name)
}

// Opens a file inside the subfolder.
func (self *takeoutFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	return self.folder.OpenFile(self.name + "/" + name)
}

// Visits the files under a prefix inside the subfolder, named from the subfolder on.
func (self *takeoutFolder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	below := self.name
	if prefix != "" {
		below += "/" + prefix
	}
	return self.folder.ListFiles(below, func(name string, byteCount int64) error {
		return visit(strings.TrimPrefix(name, self.name+"/"), byteCount)
	})
}

// See StorageFolderRemover. Only where removes says so.
func (self *takeoutFolder) RemoveFile(name string) error {
	return self.folder.(StorageFolderRemover).RemoveFile(self.name + "/" + name)
}

// Whether the folder underneath can delete files.
func (self *takeoutFolder) removes() bool {
	_, ok := self.folder.(StorageFolderRemover)
	return ok
}

// The room of a place for a copy that begins there, or goes on there where it is the stopped one's. It writes nothing.
func (self *Takeout) Room(ctx context.Context, place *TakeoutPlace, logins bool) (*TakeoutRoom, error) {
	state, err := self.kept()
	if err != nil {
		return nil, err
	}
	room := &TakeoutRoom{FreeByteCount: -1}
	if place != nil && place.FreeByteCount != nil {
		room.FreeByteCount = place.FreeByteCount()
	}
	if state.Copy != nil {
		room.NeedByteCount = takeoutNeed(state.Copy.TotalByteCount-state.Copy.DoneByteCount, state.Copy.TotalCount-state.Copy.DoneCount)
		return room, nil
	}
	self.stateLock.Lock()
	counted := self.counted
	self.stateLock.Unlock()
	if counted == nil || !counted.whole {
		// nothing where it is counted already
		self.Measure()
		if err := self.Wait(ctx); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.counted == nil {
		return nil, &TakeoutError{Problem: cmp.Or(self.countErr, TakeoutProblemFailed)}
	}
	byteCount := int64(0)
	for _, part := range self.counted.parts {
		if logins || part.Kind != TakeoutPartLogins {
			byteCount += part.ByteCount
		}
	}
	room.NeedByteCount = takeoutNeed(byteCount, self.counted.fileCount)
	return room, nil
}

// The room that so much takes in so many files.
func takeoutNeed(byteCount int64, count int64) int64 {
	return max(0, byteCount) + max(0, count)*takeoutFileOverheadByteCount
}

// Whether the person's yes allows a copy, with the logins or without.
func checkTakeoutConsent(consent TakeoutConsent, logins bool) error {
	switch {
	case consent == TakeoutConsentUnlock, consent == TakeoutConsentWord && !logins:
		return nil
	case consent == TakeoutConsentWord:
		return &TakeoutError{Problem: TakeoutProblemUnlock, Err: errors.New("the logins need this device's unlock")}
	}
	return &TakeoutError{Problem: TakeoutProblemUnlock}
}

// Begins a copy at a place, and goes on after it returns: a *TakeoutError refuses it.
func (self *Takeout) Begin(ctx context.Context, args *TakeoutArgs) error {
	if err := checkTakeoutConsent(args.Consent, args.Logins); err != nil {
		return err
	}
	if args.Logins && self.sidecar.asksInBrowser() {
		// its files go through the page, which gets no login
		return &TakeoutError{Problem: TakeoutProblemUnlock, Err: errors.New("a browser gives no logins")}
	}
	if args.Place == nil || args.Place.Folder == nil {
		return &TakeoutError{Problem: TakeoutProblemFolder}
	}
	state, err := self.kept()
	if err != nil {
		return err
	}
	if state.Copy != nil {
		// one that stopped is gone on with, or let go of first
		return &TakeoutError{Problem: TakeoutProblemBusy}
	}
	memberId, ok := self.member()
	if !ok {
		return &TakeoutError{Problem: TakeoutProblemUnavailable}
	}
	begun := self.sidecar.clock.Now()
	folderName, err := takeoutFolderName(args.Place.Folder, self.networkName(), begun)
	if err != nil {
		return err
	}
	copied := &TakeoutCopy{
		CopyId: NewId(), PlaceId: args.Place.Id, PlaceName: args.Place.Name, FolderName: folderName, Logins: args.Logins, BegunMillis: begun.UnixMilli(),
	}
	return self.beginAt(args.Place, func(ctx context.Context, running *takeoutRunning) error {
		if state, err := self.kept(); err != nil {
			return err
		} else if state.Copy != nil {
			// another copy came first, and stopped
			return &TakeoutError{Problem: TakeoutProblemBusy}
		}
		folder := &takeoutFolder{folder: args.Place.Folder, name: folderName}
		if err := self.dropJournal(func(run int) bool { return true }); err != nil {
			return self.ended(err)
		}
		// kept before the first file is there: a file that nobody knows of would stay in the folder
		if err := self.change(func(state *takeoutState) {
			*state = takeoutState{Copy: copied, MemberId: memberId, Path: args.Place.Path, ArchiveByteCount: max(0, args.Place.ArchiveByteCount)}
		}); err != nil {
			return self.ended(err)
		}
		if err := self.markUnfinished(ctx, folder); err != nil {
			// nothing of it is there, so there is nothing to go on with
			self.change(func(state *takeoutState) { *state = takeoutState{Problem: TakeoutProblemOf(err)} })
			return err
		}
		return self.ended(self.copyAll(ctx, running, args.Place, folder))
	})
}

// Goes on with the stopped copy, at args.Place.
func (self *Takeout) GoOn(ctx context.Context, args *TakeoutArgs) error {
	state, err := self.kept()
	if err != nil {
		return err
	}
	if memberId, ok := self.member(); state.Copy == nil || !ok || memberId != state.MemberId {
		// a copy is its own person's to go on with
		return &TakeoutError{Problem: TakeoutProblemUnavailable}
	}
	if err := checkTakeoutConsent(args.Consent, state.Copy.Logins); err != nil {
		return err
	}
	if args.Place == nil || args.Place.Folder == nil {
		return &TakeoutError{Problem: TakeoutProblemFolderGone}
	}
	copyId := state.Copy.CopyId
	return self.beginAt(args.Place, func(ctx context.Context, running *takeoutRunning) error {
		// as it is now, when nothing else changes it any more
		state, err := self.kept()
		if err != nil {
			return err
		}
		if state.Copy == nil || state.Copy.CopyId != copyId {
			return &TakeoutError{Problem: TakeoutProblemUnavailable}
		}
		folder := &takeoutFolder{folder: args.Place.Folder, name: state.Copy.FolderName}
		marked, err := self.checkUnfinished(folder, state, args.Place.Id == state.Copy.PlaceId)
		if err != nil {
			return self.ended(err)
		}
		if !marked {
			if err := self.markUnfinished(ctx, folder); err != nil {
				return self.ended(err)
			}
		}
		if err := self.change(func(state *takeoutState) {
			state.Problem = TakeoutProblemNone
			state.Copy.PlaceId, state.Copy.PlaceName, state.Path = args.Place.Id, args.Place.Name, args.Place.Path
		}); err != nil {
			return self.ended(err)
		}
		return self.ended(self.copyAll(ctx, running, args.Place, folder))
	})
}

// Begins what copies into place, whose folder hears of the cancel and of the end (TakeoutFolderEnder).
func (self *Takeout) beginAt(place *TakeoutPlace, work func(ctx context.Context, running *takeoutRunning) error) error {
	ender, ok := place.Folder.(TakeoutFolderEnder)
	if !ok {
		return self.begin(true, work)
	}
	return self.begin(true, func(ctx context.Context, running *takeoutRunning) error {
		defer ender.EndCopy()
		defer context.AfterFunc(ctx, ender.CancelCopy)()
		return work(ctx, running)
	})
}

// Keeps why a copy stopped: nothing for one that was cancelled.
func (self *Takeout) ended(err error) error {
	if err == nil {
		return nil
	}
	problem := TakeoutProblemOf(err)
	if errors.Is(err, context.Canceled) {
		problem = TakeoutProblemNone
	}
	if changeErr := self.change(func(state *takeoutState) { state.Problem = problem }); changeErr != nil {
		self.sidecar.log.Warningf("[takeout]the copy stopped, and why isn't kept: %s", TakeoutProblemOf(changeErr))
	}
	return err
}

// The name of a copy's folder: the network's name and the day, and a number where the place has one of that name.
func takeoutFolderName(folder StorageFolder, network string, begun time.Time) (string, error) {
	network = takeoutNamePart(strings.ReplaceAll(strings.TrimSpace(network), " ", "-"))
	if network == "_" || strings.Contains(network, "~") || 64 < len(network) {
		network = "network"
	}
	name := "ur-takeout-" + network + "-" + begun.Format("2006-01-02")
	errFound := errors.New("found")
	for number := 1; number < 1000; number += 1 {
		numbered := name
		if 1 < number {
			numbered = fmt.Sprintf("%s-%d", name, number)
		}
		err := folder.ListFiles(numbered, func(string, int64) error { return errFound })
		if err == nil {
			return numbered, nil
		}
		if !errors.Is(err, errFound) {
			return "", takeoutPlaceError(err)
		}
	}
	return "", &TakeoutError{Problem: TakeoutProblemFolder}
}

// Says in the folder that the copy in it isn't whole, and whose it is. ZIP files need no such file: what is there of them
// is whole, and a browser would hand it out.
func (self *Takeout) markUnfinished(ctx context.Context, folder *takeoutFolder) error {
	state, err := self.kept()
	if err != nil || 0 < state.ArchiveByteCount {
		return err
	}
	_, err = takeoutWriteFile(ctx, folder, takeoutUnfinishedName, time.Time{}, nil, func(ctx context.Context, out io.Writer) error {
		_, err := io.WriteString(out, takeoutUnfinishedText(state.Copy))
		return err
	})
	return err
}

// Whether folder is where the stopped copy is. same: the person gave no other place than the one it began in. marked is
// false for a folder that says so in its README.txt alone, where the process ended after everything was written and before
// it was known here.
func (self *Takeout) checkUnfinished(folder *takeoutFolder, state *takeoutState, same bool) (marked bool, err error) {
	absent := &TakeoutError{Problem: TakeoutProblemFolderOther}
	if same {
		absent = &TakeoutError{Problem: TakeoutProblemFolderGone}
	}
	if 0 < state.ArchiveByteCount {
		if state.ArchiveCount == 0 {
			// none was finished: any place will do
			return true, nil
		}
		errFound := errors.New("found")
		err := folder.ListFiles("", func(string, int64) error { return errFound })
		if errors.Is(err, errFound) || err == nil && same && !folder.removes() {
			return true, nil
		}
		return false, absent
	}
	says := func(name string) bool {
		file, _, err := folder.OpenFile(name)
		if err != nil {
			return false
		}
		defer file.Close()
		text, err := io.ReadAll(io.LimitReader(file, 64*1024))
		return err == nil && strings.Contains(string(text), state.Copy.CopyId.String())
	}
	if marked = says(takeoutUnfinishedName); !marked && !says(takeoutReadmeName) {
		return false, absent
	}
	return marked, nil
}

// One copy under way.
type takeoutCopying struct {
	takeout  *Takeout
	running  *takeoutRunning
	place    *TakeoutPlace
	folder   *takeoutFolder
	store    SidecarStore
	journal  *takeoutJournal
	sections []takeoutSection
	// what a try of this run couldn't read, by key and stamp: it isn't tried in every round
	unread map[string]string
	// what the last walk of the sections found
	counted *takeoutCount
	// where the pass is
	kind TakeoutPartKind
}

// Copies until the copy is whole: see the file header.
func (self *Takeout) copyAll(ctx context.Context, running *takeoutRunning, place *TakeoutPlace, folder *takeoutFolder) error {
	state, err := self.kept()
	if err != nil {
		return err
	}
	store, err := self.openStore()
	if err != nil {
		return &TakeoutError{Problem: TakeoutProblemLocked, Err: err}
	}
	copying := &takeoutCopying{takeout: self, running: running, place: place, folder: folder, store: store, unread: map[string]string{}}
	if copying.journal, err = newTakeoutJournal(store); err != nil {
		return takeoutStoreError(err)
	}
	if err := takeoutStoreError(copying.journal.remove(func(run int) bool {
		return run < state.From || state.Sweep != 0 && state.Sweep <= run
	})); err != nil {
		return err
	}
	if err := self.attempt(ctx, running, func() error {
		copying.sections, err = self.sections(ctx, state.Copy.Logins)
		return err
	}); err != nil {
		return err
	}
	for round := 1; ; round += 1 {
		missing, tables, err := copying.sweep(ctx, takeoutRoundCount < round)
		if err != nil {
			return err
		}
		if round == 1 {
			if err := copying.checkRoom(); err != nil {
				return err
			}
			self.noteOnce(ctx)
			if slices.ContainsFunc(copying.counted.unreads, func(unread *takeoutUnread) bool { return unread.many }) {
				// it may be read by the time the rest is copied
				missing += 1
			}
		}
		ends := missing == 0
		if ends && tables == 0 {
			break
		}
		tooFast := takeoutMostRoundCount < round
		if ends || !tooFast {
			stale, err := copying.pass(ctx, ends)
			if err != nil {
				return err
			}
			if ends && !stale || !folder.removes() {
				break
			}
		}
		if tooFast {
			return &TakeoutError{Problem: TakeoutProblemFailed, Err: errors.New("things are erased faster than they can be copied")}
		}
	}
	return copying.finish(ctx)
}

// Whether what is missing fits.
func (self *takeoutCopying) checkRoom() error {
	state, err := self.takeout.kept()
	if err != nil {
		return err
	}
	if self.place.FreeByteCount == nil {
		return nil
	}
	free := self.place.FreeByteCount()
	need := takeoutNeed(state.Copy.TotalByteCount-state.Copy.DoneByteCount, state.Copy.TotalCount-state.Copy.DoneCount)
	if 0 <= free && free < need {
		return &TakeoutError{Problem: TakeoutProblemNoRoom, Err: fmt.Errorf("%d bytes are free, and %d are needed", free, need)}
	}
	return nil
}

// Compares the journal with the network: see the file header. missing is how many things are to be copied, where it settles
// those alone that the copy had and without the tables, of which tables is the number.
func (self *takeoutCopying) sweep(ctx context.Context, settles bool) (missing int64, tables int64, err error) {
	state, err := self.takeout.kept()
	if err != nil {
		return 0, 0, err
	}
	archives := 0 < state.ArchiveByteCount
	held, err := self.journal.read(0)
	if err != nil {
		return 0, 0, takeoutStoreError(err)
	}
	writer, err := self.journal.begin(state.From)
	if err != nil {
		return 0, 0, takeoutStoreError(err)
	}
	if err := self.takeout.change(func(state *takeoutState) { state.Sweep = writer.run }); err != nil {
		return 0, 0, err
	}
	miss := func(table bool) {
		if settles && table {
			tables += 1
		} else {
			missing += 1
		}
	}
	// whether each archive is there, and those that go
	standing, dirty := map[int]bool{}, map[int]bool{}
	removes, handed := self.folder.removes(), int64(0)
	archiveStands := func(number int) bool {
		if _, ok := standing[number]; !ok {
			standing[number] = takeoutFileStands(self.folder, takeoutArchiveName(state.Copy.FolderName, number), -1)
		}
		return standing[number]
	}
	drop := func(entry *takeoutEntry) error {
		switch {
		case entry.Unread != "":
			return nil
		case archives && !removes:
			// a file that was handed out can't be taken back: what is copied anew goes into another one
			if entry.Done && archiveStands(entry.Archive) {
				handed += 1
			}
			return nil
		case archives:
			dirty[entry.Archive] = true
			return nil
		}
		return takeoutRemoveFile(self.folder, entry.Name)
	}
	// whether what was copied is still there
	there := func(entry *takeoutEntry) bool {
		switch {
		case !entry.Done || entry.Unread != "":
			return false
		case archives:
			return archiveStands(entry.Archive)
		}
		return takeoutFileStands(self.folder, entry.Name, entry.ByteCount)
	}
	stands := func(entry *takeoutEntry, item *takeoutItem) bool {
		if tried, ok := self.unread[item.key]; entry.Unread != "" {
			// one that this run tried isn't tried again
			return ok && (settles || entry.is(item) && tried == item.stamp)
		}
		// where it settles, one that only changed is a copy of how it was
		return (entry.is(item) || settles && !item.table && entry.Erased == item.erased) && there(entry)
	}
	counted := newTakeoutCount()
	keptByteCount := int64(0)
	// one that the walk is past, or came to and found another
	leave := func(entry *takeoutEntry, passed bool) error {
		if passed && counted.unknown(entry.Key) && there(entry) {
			keptByteCount += entry.WantByteCount
			counted.keptCount += 1
			return takeoutStoreError(writer.keep(entry))
		}
		return drop(entry)
	}
	if err := self.takeout.walkAll(ctx, self.running, self.sections, counted, func(section takeoutSection, item *takeoutItem) error {
		counted.add(section.partKind(), item)
		for {
			entry, err := held.nextUpTo(item.key)
			if err != nil {
				return takeoutStoreError(err)
			}
			if entry == nil {
				// what came since the last pass is left to the next copy where this one settles
				if !settles || item.table {
					miss(item.table)
				}
				return nil
			}
			if entry.Key == item.key {
				if stands(entry, item) {
					return takeoutStoreError(writer.keep(entry))
				}
				miss(item.table)
				return leave(entry, false)
			}
			if err := leave(entry, true); err != nil {
				return err
			}
		}
	}); err != nil {
		return 0, 0, err
	}
	for {
		entry, err := held.next()
		if err != nil {
			return 0, 0, takeoutStoreError(err)
		}
		if entry == nil {
			break
		}
		if err := leave(entry, true); err != nil {
			return 0, 0, err
		}
	}
	if err := takeoutStoreError(writer.flush()); err != nil {
		return 0, 0, err
	}
	if 0 < len(dirty) {
		if writer, err = self.dropArchives(state, writer.run, dirty, miss); err != nil {
			return 0, 0, err
		}
	}
	counted.fileCount += counted.keptCount
	return missing, tables, self.swept(writer.run, counted, keptByteCount, handed, archives)
}

// Takes the archives of dirty away, and what stands in run without them into a run of its own. miss is told of each thing
// that still stood and went with them.
func (self *takeoutCopying) dropArchives(state *takeoutState, run int, dirty map[int]bool, miss func(table bool)) (writer *takeoutJournalWriter, err error) {
	for number := range dirty {
		if 0 < number {
			if err := takeoutRemoveFile(self.folder, takeoutArchiveName(state.Copy.FolderName, number)); err != nil {
				return nil, err
			}
		}
	}
	whole, err := self.journal.read(run)
	if err != nil {
		return nil, takeoutStoreError(err)
	}
	if writer, err = self.journal.begin(run); err != nil {
		return nil, takeoutStoreError(err)
	}
	for {
		entry, err := whole.next()
		if err != nil {
			return nil, takeoutStoreError(err)
		}
		if entry == nil {
			return writer, takeoutStoreError(writer.flush())
		}
		if entry.Unread == "" && dirty[entry.Archive] {
			miss(entry.Table)
			continue
		}
		if err := writer.keep(entry); err != nil {
			return nil, takeoutStoreError(err)
		}
	}
}

// Has run, a sweep's, count alone. keptByteCount is what stands of what can't be told, and handed how many things more of
// handed out files are gone.
func (self *takeoutCopying) swept(run int, counted *takeoutCount, keptByteCount int64, handed int64, archives bool) error {
	// from here on what is before run counts no more, whether it is removed yet or not
	held, err := self.journal.read(run)
	if err != nil {
		return takeoutStoreError(err)
	}
	doneByteCount, doneCount, used := int64(0), int64(0), map[int]bool{}
	for {
		entry, err := held.next()
		if err != nil {
			return takeoutStoreError(err)
		}
		if entry == nil {
			break
		}
		doneByteCount, doneCount = doneByteCount+entry.WantByteCount, doneCount+1
		if archives && entry.Unread == "" {
			used[entry.Archive] = true
		}
	}
	total, totalCount := keptByteCount, counted.fileCount
	for _, part := range counted.parts {
		total += part.ByteCount
	}
	self.takeout.stateLock.Lock()
	before := self.takeout.counted
	self.takeout.stateLock.Unlock()
	if err := self.takeout.change(func(state *takeoutState) {
		state.From, state.Sweep = run, 0
		state.Copy.DoneByteCount, state.Copy.DoneCount = doneByteCount, doneCount
		state.Copy.TotalByteCount, state.Copy.TotalCount = total, totalCount
		if before != nil && before.whole {
			// a count before the copy may have read what can't be read now
			state.Known = before.known(state.Known)
		}
		state.Known = counted.known(state.Known)
		state.Handed += handed
		state.FreeArchives = nil
		// the number of a file that was handed out stays its own
		for number := 1; archives && self.folder.removes() && number <= state.ArchiveCount; number += 1 {
			if !used[number] {
				state.FreeArchives = append(state.FreeArchives, number)
			}
		}
		state.Parts = nil
	}); err != nil {
		return err
	}
	self.counted = counted
	counted.whole = true
	self.takeout.stateLock.Lock()
	self.takeout.counted = counted
	self.takeout.stateLock.Unlock()
	self.takeout.tell()
	return takeoutStoreError(self.journal.remove(func(other int) bool { return other < run }))
}

// A thing of a batch, and what stands of it. item is nil for one that the copy has.
type takeoutWork struct {
	entry *takeoutEntry
	item  *takeoutItem
}

// Copies what the last sweep missed. ends: this is the last pass, which copies the tables, and what lost something to an
// erasure since the sweep. stale says that an archive still has something that is gone or changed since, which only another
// sweep takes away.
func (self *takeoutCopying) pass(ctx context.Context, ends bool) (stale bool, err error) {
	state, err := self.takeout.kept()
	if err != nil {
		return false, err
	}
	held, err := self.journal.read(0)
	if err != nil {
		return false, takeoutStoreError(err)
	}
	writer, err := self.journal.begin(state.From)
	if err != nil {
		return false, takeoutStoreError(err)
	}
	archives := 0 < state.ArchiveByteCount
	batch, batchByteCount, batchTables := []*takeoutWork{}, int64(0), false
	mostCount, mostByteCount := takeoutBatchCount, int64(takeoutBatchByteCount)
	if archives {
		mostCount, mostByteCount = takeoutArchiveCount, state.ArchiveByteCount
	}
	flush := func() error {
		works := batch
		batch, batchByteCount = nil, 0
		if len(works) == 0 {
			return nil
		}
		return self.copyBatch(ctx, writer, works)
	}
	counted := newTakeoutCount()
	// gone or changed since the sweep: stays is true for one that stands for now, which the next one judges. passed: the
	// walk is past it, so it isn't in the walk
	drop := func(entry *takeoutEntry, passed bool) (stays bool, err error) {
		switch {
		case entry.Unread != "":
			return false, nil
		case archives || passed && counted.unknown(entry.Key):
			if passed && counted.unknown(entry.Key) {
				counted.keptCount += 1
			} else {
				stale = true
			}
			batch = append(batch, &takeoutWork{entry: entry})
			if mostCount <= len(batch) {
				return true, flush()
			}
			return true, nil
		}
		return false, takeoutRemoveFile(self.folder, entry.Name)
	}
	inPart := func(kind TakeoutPartKind) error {
		if self.kind == kind {
			return nil
		}
		if err := flush(); err != nil {
			return err
		}
		whole := self.kind
		self.kind = kind
		return self.takeout.change(func(state *takeoutState) {
			state.Copy.PartKind = kind
			if whole != "" && !slices.Contains(state.Parts, whole) {
				state.Parts = append(state.Parts, whole)
			}
		})
	}
	if err := self.takeout.walkAll(ctx, self.running, self.sections, counted, func(section takeoutSection, item *takeoutItem) error {
		if err := inPart(section.partKind()); err != nil {
			return err
		}
		work, dropped := &takeoutWork{item: item}, false
		for work.entry == nil {
			entry, err := held.nextUpTo(item.key)
			if err != nil {
				return takeoutStoreError(err)
			}
			switch {
			case entry == nil && ends && !item.table && !dropped:
				// it came since the last sweep, and is left to the next copy
				return nil
			case entry == nil:
				work.entry = &takeoutEntry{
					Key: item.key, Name: item.name, Original: item.original, Stamp: item.stamp, Erased: item.erased, WantByteCount: item.byteCount,
					Aside: item.aside, Holds: item.holds, Table: item.table,
				}
				if !item.time.IsZero() {
					work.entry.TimeMillis = item.time.UnixMilli()
				}
			case entry.Key == item.key && (entry.is(item) || ends && !item.table && entry.Erased == item.erased):
				work.entry, work.item = entry, nil
			default:
				stays, err := drop(entry, entry.Key != item.key)
				if err != nil {
					return err
				}
				if entry.Key == item.key {
					if stays {
						counted.add(section.partKind(), item)
						return nil
					}
					dropped = true
				}
			}
		}
		counted.add(section.partKind(), item)
		alone := work.item != nil && archives && takeoutAloneByteCount < item.byteCount
		// tables have an archive to themselves, so that one which changes takes nothing else away with it
		apart := archives && self.folder.removes() && batchTables != item.table
		if alone || apart || mostCount <= len(batch) || 0 < batchByteCount && mostByteCount < batchByteCount+item.byteCount {
			if err := flush(); err != nil {
				return err
			}
		}
		batch, batchTables = append(batch, work), item.table
		if work.item != nil {
			batchByteCount += item.byteCount
		}
		if alone {
			return flush()
		}
		return nil
	}); err != nil {
		return false, err
	}
	for {
		entry, err := held.next()
		if err != nil {
			return false, takeoutStoreError(err)
		}
		if entry == nil {
			break
		}
		if _, err := drop(entry, true); err != nil {
			return false, err
		}
	}
	if err := inPart(""); err != nil {
		return false, err
	}
	if err := takeoutStoreError(writer.flush()); err != nil {
		return false, err
	}
	// the run says all that stands, what was taken away behind its last thing included
	if err := self.takeout.change(func(state *takeoutState) { state.From = writer.run }); err != nil {
		return false, err
	}
	self.counted = counted
	return stale, takeoutStoreError(self.journal.remove(func(run int) bool { return run < writer.run }))
}

// Copies the things of a batch, and has the journal say so before and after.
func (self *takeoutCopying) copyBatch(ctx context.Context, writer *takeoutJournalWriter, works []*takeoutWork) error {
	state, err := self.takeout.kept()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(works, func(work *takeoutWork) bool { return work.item != nil }) {
		for _, work := range works {
			if err := writer.keep(work.entry); err != nil {
				return takeoutStoreError(err)
			}
		}
		return nil
	}
	batch := &takeoutBatch{copying: self, works: works}
	if 0 < state.ArchiveByteCount {
		if err := batch.nextArchive(); err != nil {
			return err
		}
	}
	if batch.settle, err = writer.plan(batch.entries()); err != nil {
		return takeoutStoreError(err)
	}
	if 0 < state.ArchiveByteCount {
		err = batch.copyArchives(ctx, state)
	} else {
		err = batch.copyFiles(ctx)
	}
	// what was copied stands also where the rest wasn't
	if standErr := batch.stand(); err == nil {
		err = standErr
	}
	return err
}

// One batch on its way.
type takeoutBatch struct {
	copying *takeoutCopying
	works   []*takeoutWork
	settle  func(entries []*takeoutEntry) error
	archive int
	// what stands since the last settle
	byteCount int64
	count     int64
}

// The batch's entries, without those whose thing was gone when it was to be read.
func (self *takeoutBatch) entries() []*takeoutEntry {
	entries := []*takeoutEntry{}
	for _, work := range self.works {
		if work.entry != nil {
			entries = append(entries, work.entry)
		}
	}
	return entries
}

// Has the journal and the state say what stands now.
func (self *takeoutBatch) stand() error {
	if err := self.settle(self.entries()); err != nil {
		return takeoutStoreError(err)
	}
	byteCount, count := self.byteCount, self.count
	self.byteCount, self.count = 0, 0
	takeout := self.copying.takeout
	err := takeout.change(func(state *takeoutState) {
		state.Copy.DoneByteCount += byteCount
		state.Copy.DoneCount += count
	})
	takeout.stateLock.Lock()
	takeout.itemByteCount, takeout.itemWritten = 0, 0
	takeout.stateLock.Unlock()
	takeout.tellSome()
	return err
}

// Copies one thing with write, tried again as takeoutSettings says. Afterwards it stands, or is said to be unread, or is
// gone, where its entry is nil.
func (self *takeoutBatch) copyOne(ctx context.Context, work *takeoutWork, write func(told func(byteCount int64)) (int64, error)) error {
	takeout, item, entry := self.copying.takeout, work.item, work.entry
	before := self.byteCount
	begin := func() {
		takeout.stateLock.Lock()
		// what of the batch stands already, and of this thing
		takeout.itemByteCount, takeout.itemWritten = before+item.byteCount, before
		takeout.stateLock.Unlock()
	}
	told := func(byteCount int64) {
		takeout.stateLock.Lock()
		takeout.itemWritten += byteCount
		takeout.stateLock.Unlock()
		takeout.tellSome()
	}
	err := error(nil)
	for try := 1; ; try += 1 {
		err = takeout.attempt(ctx, self.copying.running, func() (err error) {
			begin()
			entry.ByteCount, err = write(told)
			return err
		})
		if refused := (*TakeoutError)(nil); ctx.Err() != nil || errors.As(err, &refused) {
			return err
		}
		if err == nil || takeoutGone(err) || takeout.settings.tryCount <= try {
			break
		}
		if !takeout.pause(ctx, takeout.settings.firstWait) {
			return ctx.Err()
		}
	}
	self.byteCount += item.byteCount
	self.count += 1
	switch {
	case err == nil:
		entry.Done = true
		if item.note != nil {
			entry.Note = item.note()
		}
	case takeoutGone(err):
		work.entry = nil
	default:
		entry.Done, entry.Unread, entry.ByteCount, entry.Archive = true, err.Error(), 0, 0
		self.copying.unread[item.key] = item.stamp
	}
	work.item = nil
	return nil
}

// Whether the entry is of item as it is now.
func (self *takeoutEntry) is(item *takeoutItem) bool {
	return self.Stamp == item.stamp && self.Erased == item.erased && self.Name == item.name
}

// Whether what was to be read isn't in the network any more, or was erased.
func takeoutGone(err error) bool {
	return errors.Is(err, ErrEvsErased) || errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, errTakeoutGone)
}

// What a section answers for a thing that went between the walk and its read.
var errTakeoutGone = errors.New("takeout: it isn't there any more")

// The batch as files of a folder.
func (self *takeoutBatch) copyFiles(ctx context.Context) error {
	for _, work := range self.works {
		if work.item == nil {
			continue
		}
		item := work.item
		if err := self.copyOne(ctx, work, func(told func(byteCount int64)) (int64, error) {
			return takeoutWriteFile(ctx, self.copying.folder, item.name, item.time, told, item.write)
		}); err != nil {
			return err
		}
	}
	return nil
}

// Gives what isn't copied yet the number of an archive that isn't there: a free one first.
func (self *takeoutBatch) nextArchive() error {
	number := 0
	if err := self.copying.takeout.change(func(state *takeoutState) {
		if 0 < len(state.FreeArchives) {
			number, state.FreeArchives = state.FreeArchives[0], state.FreeArchives[1:]
			return
		}
		state.ArchiveCount += 1
		number = state.ArchiveCount
	}); err != nil {
		return err
	}
	self.archive = number
	for _, work := range self.works {
		if work.item != nil {
			work.entry.Archive = number
		}
	}
	return nil
}

// The batch as ZIP files: one, or more where the things are larger than they said.
func (self *takeoutBatch) copyArchives(ctx context.Context, state *takeoutState) error {
	copying := self.copying
	var archive *takeoutArchive
	// what archive has, none of which stands before it does
	written := []*takeoutWork{}
	defer func() {
		if archive != nil {
			archive.abort()
		}
	}()
	open := func() (err error) {
		if archive == nil {
			archive, err = newTakeoutArchive(ctx, copying.folder, state.Copy.FolderName, self.archive)
		}
		return err
	}
	commit := func() error {
		if archive == nil {
			return nil
		}
		whole := archive
		archive = nil
		if err := whole.commit(); err != nil {
			whole.abort()
			return err
		}
		for _, work := range written {
			work.entry.Done = true
		}
		written = nil
		return self.stand()
	}
	for _, work := range self.works {
		if work.item == nil {
			continue
		}
		item := work.item
		if takeoutAloneByteCount < item.byteCount {
			// alone in its batch
			if err := self.copyOne(ctx, work, func(told func(byteCount int64)) (int64, error) {
				if archive != nil {
					archive.abort()
					archive = nil
				}
				if err := open(); err != nil {
					return 0, err
				}
				archive.out.told = told
				return archive.add(item.name, item.time, item.packed, func(out io.Writer) error { return item.write(ctx, out) })
			}); err != nil {
				return err
			}
			if work.entry == nil || work.entry.Unread != "" {
				if archive != nil {
					archive.abort()
					archive = nil
				}
				continue
			}
			work.entry.Done = false
			written = append(written, work)
			continue
		}
		var blob *Blob
		if err := self.copyOne(ctx, work, func(told func(byteCount int64)) (int64, error) {
			spooled, err := writeBlob(copying.store, NewBlobBudget(takeoutSpoolByteCount), func(out *BlobWriter) error {
				return item.write(ctx, &takeoutTellingWriter{out: out, told: told})
			})
			if err != nil {
				return 0, takeoutScratchError(err)
			}
			blob = spooled
			return blob.Size(), nil
		}); err != nil {
			return err
		}
		if blob == nil {
			continue
		}
		// it stands with its archive
		work.entry.Done = false
		err := func() error {
			defer blob.Close()
			if archive != nil && state.ArchiveByteCount < archive.byteCount()+blob.Size() {
				if err := commit(); err != nil {
					return err
				}
				if err := self.nextArchiveFrom(work); err != nil {
					return err
				}
			}
			if err := open(); err != nil {
				return err
			}
			_, err := archive.add(item.name, item.time, item.packed, func(out io.Writer) error {
				reader := blob.Reader()
				defer reader.Close()
				_, err := io.Copy(out, reader)
				return err
			})
			return err
		}()
		if err != nil {
			return err
		}
		written = append(written, work)
	}
	return commit()
}

// As nextArchive, for work, whose item is read already, and what follows it.
func (self *takeoutBatch) nextArchiveFrom(work *takeoutWork) error {
	if err := self.nextArchive(); err != nil {
		return err
	}
	work.entry.Archive = self.archive
	// planned anew before the archive is written
	return takeoutStoreError(self.settle(self.entries()))
}

// Passes p on and tells how much.
type takeoutTellingWriter struct {
	out  io.Writer
	told func(byteCount int64)
}

// Writes on and reports how much was written.
func (self *takeoutTellingWriter) Write(p []byte) (int, error) {
	count, err := self.out.Write(p)
	self.told(int64(count))
	return count, err
}

// An error of the scratch space where a full disk is what it says: this device's own, and not the place's alone.
func takeoutScratchError(err error) error {
	if gitDiskFull(err) || errors.Is(err, ErrStorageDiskFull) {
		return &TakeoutError{Problem: TakeoutProblemNoRoom, Err: err}
	}
	return err
}

// Ends a count or stops the copy, without waiting for it: what is there stays.
func (self *Takeout) Cancel() {
	self.stateLock.Lock()
	running := self.running
	self.stateLock.Unlock()
	if running != nil {
		running.cancel()
	}
}

// Waits until what runs has ended, and answers how it did, or how the last one did where nothing runs: nil for a copy that
// is whole.
func (self *Takeout) Wait(ctx context.Context) error {
	self.stateLock.Lock()
	running, endedErr := self.running, self.endedErr
	self.stateLock.Unlock()
	if running == nil {
		return endedErr
	}
	select {
	case <-running.done:
		return running.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Whether a copy runs, which the end of the process would stop.
func (self *Takeout) copies() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.running != nil && self.running.copies
}

// Whether a copy stopped and waits for GoOn, as far as this device's state was read.
func (self *Takeout) stopped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state != nil && self.state.Copy != nil && (self.running == nil || !self.running.copies)
}

// Has no copy begin until release: false where one runs.
func (self *Takeout) alone() (release func(), ok bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.running != nil && self.running.copies {
		return nil, false
	}
	self.aloneCount += 1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.aloneCount -= 1
	}, true
}

// Forgets the stopped copy. Its files stay where they are.
func (self *Takeout) ClearStopped(ctx context.Context) error {
	release, ok := self.alone()
	if !ok {
		return &TakeoutError{Problem: TakeoutProblemBusy}
	}
	defer release()
	if err := self.change(func(state *takeoutState) { *state = takeoutState{} }); err != nil {
		return err
	}
	err := self.dropJournal(func(run int) bool { return true })
	self.tell()
	return err
}

// Forgets the finished one. Its files stay.
func (self *Takeout) ClearDone(ctx context.Context) error {
	release, ok := self.alone()
	if !ok {
		return nil
	}
	defer release()
	state, err := self.kept()
	if err != nil || state.Finished == nil {
		return err
	}
	err = self.change(func(state *takeoutState) { state.Finished, state.Problem = nil, TakeoutProblemNone })
	self.tell()
	return err
}

// Removes runs of the journal.
func (self *Takeout) dropJournal(remove func(run int) bool) error {
	store, err := self.openStore()
	if err != nil {
		return takeoutStoreError(err)
	}
	journal, err := newTakeoutJournal(store)
	if err != nil {
		return takeoutStoreError(err)
	}
	return takeoutStoreError(journal.remove(remove))
}

// Ends what runs, waits for it, and lets nothing begin until release.
func (self *Takeout) still() (release func()) {
	self.stateLock.Lock()
	self.stillCount += 1
	running := self.running
	self.stateLock.Unlock()
	if running != nil {
		running.cancel()
		select {
		case <-running.done:
		case <-self.sidecar.clock.After(self.settings.stillLimit):
			// a disk that hangs keeps nobody from locking or signing out. What still runs reads and writes nothing more
			// here
			self.stateLock.Lock()
			running.lost = true
			self.stateLock.Unlock()
		}
	}
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stillCount -= 1
	}
}

// The network's store is locked, or it ended here: what runs stops, and nothing of it stays in memory. What the disk keeps
// of a copy goes with the network's own directory.
func (self *Takeout) locked() {
	release := self.still()
	defer release()
	self.stateLock.Lock()
	self.state, self.counted, self.countErr, self.endedErr, self.asksWord = nil, nil, TakeoutProblemNone, nil, false
	self.lockCount += 1
	self.stateLock.Unlock()
	self.tell()
}

// Nothing begins after it.
func (self *Takeout) close() {
	self.stateLock.Lock()
	self.closed = true
	self.stateLock.Unlock()
	self.locked()
}
