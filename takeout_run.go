//go:build !sidecar_http && !ios_extension

// A takeout as this device runs it for a person (takeout.go): one act at a time, a count or a copy, for as long as the
// network is open here.
//
//	count     walks every section and reads nothing of what is in the things. It is in memory alone
//	copy      rounds of a sweep and a pass over the same walk (takeout_copy.go)
//	stop      a cancel, a lock, the process' end, a full disk or a network that stays away. The journal says what stands
//	          (takeout_journal.go), and GoOn begins with a sweep
//	wait      what can't be reached is asked for again, a while apart, for takeoutSettings.waitLimit at most
//
// The state is a file of this device's sealed store: where the copy goes, what it has, and how the last one ended.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	takeoutStoreName     = "takeout"
	takeoutStateFileName = "state"
)

// How a run waits and tells.
type takeoutSettings struct {
	// between two tries where nothing can be reached: the first, the longest, and how long before the copy stops
	firstWait time.Duration
	mostWait  time.Duration
	waitLimit time.Duration
	// the tries of a thing that answers with an error
	tryCount int
	// how often the progress is told
	tellInterval time.Duration
	// the longest a lock waits for a write that a hung disk doesn't answer
	stillLimit time.Duration
}

// How long a takeout waits and retries, and how often it reports.
func defaultTakeoutSettings() *takeoutSettings {
	return &takeoutSettings{firstWait: time.Second, mostWait: 30 * time.Second, waitLimit: 30 * time.Minute, tryCount: 3, tellInterval: 200 * time.Millisecond, stillLimit: 10 * time.Second}
}

// What this device keeps of the copy, sealed.
type takeoutState struct {
	// the copy that runs or stopped, nil for none, and the member who began it
	Copy     *TakeoutCopy `json:"copy,omitempty"`
	MemberId Id           `json:"member_id,omitzero"`
	Path     string       `json:"path,omitempty"`
	// TakeoutPlace.ArchiveByteCount
	ArchiveByteCount int64 `json:"archive_byte_count,omitempty"`
	// the journal's runs that count begin with From. Sweep is one being made by a sweep, which counts once it is whole
	From  int `json:"from,omitempty"`
	Sweep int `json:"sweep,omitempty"`
	// the highest number an archive has had, and those up to it that are free again
	ArchiveCount int   `json:"archive_count,omitempty"`
	FreeArchives []int `json:"free_archives,omitempty"`
	// the parts that are whole
	Parts []TakeoutPartKind `json:"parts,omitempty"`
	// what each part had when it was last read whole, for one that can't be read any more
	Known []*TakeoutPart `json:"known,omitempty"`
	// how many things of files that were handed out, which nothing takes back, are gone or changed since
	Handed int64 `json:"handed,omitempty"`
	// the copy is noted in the network's record (takeout_note.go)
	Noted bool `json:"noted,omitempty"`

	Problem  TakeoutProblem   `json:"problem,omitempty"`
	Finished *TakeoutFinished `json:"finished,omitempty"`
}

// What a walk of every section found.
type takeoutCount struct {
	parts map[TakeoutPartKind]*TakeoutPart
	left  map[TakeoutLeftKind]int64
	// those of left that have a name, for the index
	names []*takeoutUnread
	// the files of the copy, where parts count what a person has
	fileCount int64
	whole     bool
	// what couldn't be read, and the keys of which nothing can be told: these, and all that begin with one of below
	unreads []*takeoutUnread
	keys    map[string]bool
	below   []string
	// how many things of these stay as they were copied
	keptCount int64
}

// An empty count.
func newTakeoutCount() *takeoutCount {
	return &takeoutCount{parts: map[TakeoutPartKind]*TakeoutPart{}, left: map[TakeoutLeftKind]int64{}, keys: map[string]bool{}}
}

// Whether nothing can be told of the thing with key, though the walk is past it: it isn't gone then.
func (self *takeoutCount) unknown(key string) bool {
	return self.keys[key] || slices.ContainsFunc(self.below, func(below string) bool { return strings.HasPrefix(key, below) })
}

// The part's count, made where there is none.
func (self *takeoutCount) part(kind TakeoutPartKind) *TakeoutPart {
	if self.parts[kind] == nil {
		self.parts[kind] = &TakeoutPart{Kind: kind}
	}
	return self.parts[kind]
}

// The parts as they were when each was last read whole, these where they are.
func (self *takeoutCount) known(before []*TakeoutPart) []*TakeoutPart {
	known := []*TakeoutPart{}
	for _, order := range takeoutParts {
		part := self.parts[order.kind]
		if part == nil {
			continue
		}
		if part.Unread {
			at := slices.IndexFunc(before, func(part *TakeoutPart) bool { return part.Kind == order.kind })
			if at < 0 {
				continue
			}
			part = before[at]
		}
		known = append(known, &TakeoutPart{Kind: part.Kind, Count: part.Count, ByteCount: part.ByteCount})
	}
	return known
}

// What of unreads is more than one thing, whole parts first, those with how much isn't in have by known.
func takeoutMissing(unreads []*takeoutUnread, known []*TakeoutPart, have map[TakeoutPartKind]*TakeoutPart) []*TakeoutMissing {
	missing := []*TakeoutMissing{}
	for _, unread := range unreads {
		if !unread.many {
			continue
		}
		one := &TakeoutMissing{PartKind: unread.kind, Name: unread.name, Count: unread.count}
		if at := slices.IndexFunc(known, func(part *TakeoutPart) bool { return part.Kind == unread.kind }); unread.name == "" && 0 <= at {
			one.Count, one.ByteCount = known[at].Count, known[at].ByteCount
			if held := have[unread.kind]; held != nil {
				one.Count, one.ByteCount = max(0, one.Count-held.Count), max(0, one.ByteCount-held.ByteCount)
			}
		}
		missing = append(missing, one)
	}
	slices.SortStableFunc(missing, func(a *TakeoutMissing, b *TakeoutMissing) int {
		return cmp.Compare(min(1, len(a.Name)), min(1, len(b.Name)))
	})
	return missing
}

// Adds one thing to the count of its part.
func (self *takeoutCount) add(kind TakeoutPartKind, item *takeoutItem) {
	part := self.part(kind)
	self.fileCount += 1
	if !item.aside {
		part.Count += max(1, item.holds)
	}
	part.ByteCount += item.byteCount
	part.About = part.About || item.byteCount == 0
}

// The parts in the copy's order.
func (self *takeoutCount) list() []*TakeoutPart {
	parts := []*TakeoutPart{}
	for _, known := range takeoutParts {
		if part := self.parts[known.kind]; part != nil {
			shown := *part
			parts = append(parts, &shown)
		}
	}
	return parts
}

// What isn't in the copy, in one order.
func (self *takeoutCount) leftList() []*TakeoutLeft {
	left := []*TakeoutLeft{}
	for kind, count := range self.left {
		left = append(left, &TakeoutLeft{Kind: kind, Count: count})
	}
	slices.SortFunc(left, func(a *TakeoutLeft, b *TakeoutLeft) int { return cmp.Compare(a.Kind, b.Kind) })
	return left
}

// One act under way.
type takeoutRunning struct {
	cancel context.CancelFunc
	// closed at its end, after err was set
	done chan struct{}
	err  error
	// a copy, and not a count
	copies  bool
	waiting bool
	// a lock went by before it ended: what it still says is of a network that isn't open here any more
	lost bool
}

// See takeout.go. Safe for concurrent use.
type Takeout struct {
	sidecar   *Sidecar
	callbacks *CallbackList[func()]
	settings  *takeoutSettings
	// what a copy has, the logins only where they are asked for
	sections func(ctx context.Context, logins bool) ([]takeoutSection, error)
	// the takeout's directory of this network's sealed store
	openStore func() (SidecarStore, error)
	// whether the network can only be read
	readOnly func() bool
	// the member whose device this is, and the network's name, "" for none
	member      func() (Id, bool)
	networkName func() string
	// notes the copy in the network's record, or answers why that can't be done yet (takeout_note.go)
	note func(ctx context.Context) error

	// held over each write of the state
	saveLock sync.Mutex

	stateLock  sync.Mutex
	closed     bool
	stillCount int
	// acts that change the state while nothing may begin
	aloneCount int
	// how often the store was locked: what was read before the last time isn't of this network
	lockCount int
	running   *takeoutRunning
	// how the last act that ended did, for a Wait that comes after it
	endedErr error
	counted  *takeoutCount
	countErr TakeoutProblem
	// nil while it wasn't read
	state  *takeoutState
	toldAt time.Time
	// of the thing being copied: what it is expected to have, and what of it is written
	itemByteCount int64
	itemWritten   int64
	// this computer was found without an unlock to ask for, by the daemon
	asksWord bool
}

// A Sidecar's takeout with the default settings, its sections and its sealed store.
func newTakeout(sidecar *Sidecar) *Takeout {
	takeout := &Takeout{sidecar: sidecar, callbacks: NewCallbackList[func()](), settings: defaultTakeoutSettings()}
	takeout.sections = func(ctx context.Context, logins bool) ([]takeoutSection, error) {
		takeout.stateLock.Lock()
		here := !takeout.asksWord && !sidecar.asksInBrowser()
		takeout.stateLock.Unlock()
		return sidecar.takeoutSections(ctx, logins, here)
	}
	takeout.openStore = func() (SidecarStore, error) {
		if sidecar.enrolledNetworkId() == nil {
			return nil, ErrSidecarNoIdentity
		}
		return sidecar.LocalStore().Directory(takeoutStoreName, takeoutStoreName)
	}
	takeout.readOnly = sidecar.takeoutReadOnly
	takeout.member, takeout.networkName = sidecar.OwnMemberId, sidecar.TokenNetworkName
	takeout.note = sidecar.noteTakeout
	return takeout
}

// Calls callback after each change of what Standing answers, at most a few times a second while a copy runs, until
// remove.
func (self *Takeout) AddCallback(callback func()) (remove func()) {
	callbackId := self.callbacks.Add(callback)
	return func() { self.callbacks.Remove(callbackId) }
}

// Tells every watcher that the takeout changed.
func (self *Takeout) tell() {
	for _, callback := range self.callbacks.Get() {
		callback()
	}
}

// Tells unless that was done a moment ago.
func (self *Takeout) tellSome() {
	now := self.sidecar.clock.Now()
	self.stateLock.Lock()
	due := self.settings.tellInterval <= now.Sub(self.toldAt)
	if due {
		self.toldAt = now
	}
	self.stateLock.Unlock()
	if due {
		self.tell()
	}
}

// What this device keeps, read once. Read-only.
func (self *Takeout) kept() (*takeoutState, error) {
	self.stateLock.Lock()
	state := self.state
	self.stateLock.Unlock()
	if state != nil {
		return state, nil
	}
	self.saveLock.Lock()
	defer self.saveLock.Unlock()
	return self.keptLocked()
}

// kept with saveLock held.
func (self *Takeout) keptLocked() (*takeoutState, error) {
	self.stateLock.Lock()
	state, lockCount, lost := self.state, self.lockCount, self.running != nil && self.running.lost
	self.stateLock.Unlock()
	if lost {
		return nil, &TakeoutError{Problem: TakeoutProblemLocked, Err: ErrSidecarStoreLocked}
	}
	if state != nil {
		return state, nil
	}
	store, err := self.openStore()
	if err != nil {
		return nil, &TakeoutError{Problem: TakeoutProblemLocked, Err: err}
	}
	state = &takeoutState{}
	reader, err := store.Open(takeoutStateFileName)
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, &TakeoutError{Problem: TakeoutProblemLocked, Err: err}
	}
	if err == nil {
		defer reader.Close()
		content, err := io.ReadAll(reader)
		if err != nil {
			return nil, &TakeoutError{Problem: TakeoutProblemLocked, Err: err}
		}
		if json.Unmarshal(content, state) != nil {
			// of a later version: nothing of it can be gone on with
			state = &takeoutState{}
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lockCount != lockCount {
		return nil, &TakeoutError{Problem: TakeoutProblemLocked, Err: ErrSidecarStoreLocked}
	}
	self.state = state
	return state, nil
}

// Changes what this device keeps, on the disk first.
func (self *Takeout) change(change func(state *takeoutState)) error {
	self.saveLock.Lock()
	defer self.saveLock.Unlock()
	self.stateLock.Lock()
	lockCount := self.lockCount
	self.stateLock.Unlock()
	state, err := self.keptLocked()
	if err != nil {
		return err
	}
	changed := *state
	if changed.Copy != nil {
		copied := *changed.Copy
		changed.Copy = &copied
	}
	changed.FreeArchives, changed.Parts = slices.Clone(changed.FreeArchives), slices.Clone(changed.Parts)
	change(&changed)
	store, err := self.openStore()
	if err != nil {
		return &TakeoutError{Problem: TakeoutProblemLocked, Err: err}
	}
	content, err := json.Marshal(&changed)
	if err != nil {
		return err
	}
	writer, err := store.Create(takeoutStateFileName)
	if err != nil {
		return takeoutStoreError(err)
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return takeoutStoreError(err)
	}
	if err := writer.Commit(); err != nil {
		return takeoutStoreError(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lockCount != lockCount {
		return &TakeoutError{Problem: TakeoutProblemLocked, Err: ErrSidecarStoreLocked}
	}
	self.state = &changed
	return nil
}

// An error of this device's own store.
func takeoutStoreError(err error) error {
	if refused := (*TakeoutError)(nil); err == nil || errors.As(err, &refused) {
		return err
	}
	if gitDiskFull(err) || errors.Is(err, ErrStorageDiskFull) {
		return &TakeoutError{Problem: TakeoutProblemNoRoom, Err: err}
	}
	if errors.Is(err, ErrSidecarStoreLocked) {
		return &TakeoutError{Problem: TakeoutProblemLocked, Err: err}
	}
	return &TakeoutError{Problem: TakeoutProblemFailed, Err: err}
}

// Where it stands. It reads this device alone and counts nothing.
func (self *Takeout) Standing(ctx context.Context) (*TakeoutStanding, error) {
	state, err := self.kept()
	if err != nil {
		return nil, err
	}
	readOnly := self.readOnly()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	standing := &TakeoutStanding{State: TakeoutIdle, ReadOnly: readOnly, CanLogins: !self.asksWord && !self.sidecar.asksInBrowser(), Problem: state.Problem}
	if self.asksWord {
		standing.AsksWord = TakeoutWord
	}
	if self.counted != nil {
		standing.Parts, standing.Left = self.counted.list(), self.counted.leftList()
		standing.Missing = takeoutMissing(self.counted.unreads, state.Known, self.counted.parts)
		standing.LoginCount = self.counted.left[TakeoutLeftLogins] + self.counted.left[TakeoutLeftLoginsHere]
		if logins := self.counted.parts[TakeoutPartLogins]; logins != nil {
			standing.LoginCount = logins.Count
		}
	}
	switch {
	case self.running != nil && self.running.copies:
		standing.State, standing.Problem = TakeoutRunning, TakeoutProblemNone
		if self.running.waiting {
			standing.State = TakeoutWaiting
		}
	case state.Copy != nil:
		standing.State = TakeoutStopped
	case state.Finished != nil:
		finished := *state.Finished
		standing.State, standing.Finished = TakeoutDone, &finished
	case self.running != nil:
		standing.State = TakeoutCounting
	case self.counted != nil && self.counted.whole:
		standing.State = TakeoutReady
	default:
		standing.Problem = cmp.Or(standing.Problem, self.countErr)
	}
	if state.Copy != nil {
		copied := *state.Copy
		if standing.State == TakeoutStopped {
			copied.PartKind = ""
		} else {
			copied.DoneByteCount += min(self.itemWritten, self.itemByteCount)
		}
		copied.DoneByteCount, copied.DoneCount = min(copied.DoneByteCount, copied.TotalByteCount), min(copied.DoneCount, copied.TotalCount)
		standing.Copy = &copied
		for _, part := range standing.Parts {
			part.Done = slices.Contains(state.Parts, part.Kind)
		}
	}
	return standing, nil
}

// Whether this computer has no unlock to ask for: then the standing asks for the word, and a copy has no logins.
func (self *Takeout) setAsksWord(asksWord bool) {
	self.stateLock.Lock()
	changed := self.asksWord != asksWord
	self.asksWord = asksWord
	self.stateLock.Unlock()
	if changed {
		self.tell()
	}
}

// Begins an act, or says why not. It ends with work.
func (self *Takeout) begin(copies bool, work func(ctx context.Context, running *takeoutRunning) error) error {
	ctx, cancel := context.WithCancel(context.Background())
	running := &takeoutRunning{cancel: cancel, done: make(chan struct{}), copies: copies}
	self.stateLock.Lock()
	previous := self.running
	refusal := error(nil)
	switch {
	case self.closed, 0 < self.stillCount:
		refusal = &TakeoutError{Problem: TakeoutProblemLocked, Err: ErrSidecarClosed}
	case copies && 0 < self.aloneCount, previous != nil && (previous.copies || !copies):
		refusal = &TakeoutError{Problem: TakeoutProblemBusy}
	}
	if refusal != nil {
		self.stateLock.Unlock()
		cancel()
		return refusal
	}
	self.running, self.toldAt = running, time.Time{}
	self.itemByteCount, self.itemWritten = 0, 0
	self.stateLock.Unlock()
	if previous != nil {
		// a count gives way to a copy, which counts for itself
		previous.cancel()
	}
	self.tell()
	go func() {
		defer cancel()
		if previous != nil {
			<-previous.done
		}
		err := work(ctx, running)
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		self.stateLock.Lock()
		running.err = err
		if self.running == running {
			self.running = nil
			self.itemByteCount, self.itemWritten = 0, 0
			if !running.lost {
				self.endedErr = err
			}
		}
		close(running.done)
		self.stateLock.Unlock()
		self.tell()
	}()
	return nil
}

// Counts what there is, and goes on after it returns. While a copy runs, or a count, it does nothing. The parts come
// one after another.
func (self *Takeout) Measure() {
	self.begin(false, func(ctx context.Context, running *takeoutRunning) error {
		counted := newTakeoutCount()
		self.stateLock.Lock()
		if self.counted == nil {
			// an older count stays in sight until the new one is whole
			self.counted = counted
		}
		self.countErr = TakeoutProblemNone
		self.stateLock.Unlock()
		sections, err := self.sections(ctx, true)
		if err == nil {
			err = self.walkAll(ctx, running, sections, counted, func(section takeoutSection, item *takeoutItem) error {
				self.stateLock.Lock()
				counted.add(section.partKind(), item)
				self.stateLock.Unlock()
				self.tellSome()
				return nil
			})
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err != nil {
			if self.counted == counted {
				self.counted = nil
			}
			if ctx.Err() == nil {
				self.countErr = TakeoutProblemOf(err)
			}
			return err
		}
		counted.whole = true
		self.counted = counted
		return nil
	})
}

// Asks for something until it answers: what can't be reached is waited for (takeoutSettings).
func (self *Takeout) attempt(ctx context.Context, running *takeoutRunning, act func() error) error {
	wait, since := self.settings.firstWait, time.Time{}
	defer self.setWaiting(running, false)
	for {
		err := act()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !takeoutAway(err) {
			return err
		}
		now := self.sidecar.clock.Now()
		if since.IsZero() {
			since = now
		}
		if self.settings.waitLimit <= now.Sub(since) {
			return &TakeoutError{Problem: TakeoutProblemNetwork, Err: err}
		}
		self.setWaiting(running, true)
		if !self.pause(ctx, wait) {
			return ctx.Err()
		}
		wait = min(2*wait, self.settings.mostWait)
	}
}

// Waits, false where ctx ended first.
func (self *Takeout) pause(ctx context.Context, wait time.Duration) bool {
	select {
	case <-self.sidecar.clock.After(wait):
		return true
	case <-ctx.Done():
		return false
	}
}

// Records that a run waits or goes on again, telling the watchers when that changes.
func (self *Takeout) setWaiting(running *takeoutRunning, waiting bool) {
	self.stateLock.Lock()
	changed := running.waiting != waiting
	running.waiting = waiting
	self.stateLock.Unlock()
	if changed {
		self.tell()
	}
}

// One try of a section's walk.
type takeoutWalking struct {
	last    string
	started bool
	onVisit func(item *takeoutItem) error
	left    map[TakeoutLeftKind]int64
	names   []*takeoutUnread
	unreads []*takeoutUnread
}

// Something that a walk found and couldn't look into, or that the copy leaves out as left says.
type takeoutUnread struct {
	kind   TakeoutPartKind
	name   string
	reason string
	left   TakeoutLeftKind
	// its key, or with many what the keys of all of it begin with, "" for none
	key string
	// more than one thing, and how many, 0 where nobody can say
	many  bool
	count int64
	// another section says it
	quiet bool
}

// Two things in the wrong order would make one of them pass for copied.
var errTakeoutOrder = errors.New("takeout: a section's things came out of order")

// Hands a section's next thing on, refusing one that is out of key order.
func (self *takeoutWalking) visit(item *takeoutItem) error {
	if self.started && item.key <= self.last {
		return errTakeoutOrder
	}
	self.last, self.started = item.key, true
	return self.onVisit(item)
}

// Counts things that are left out of the copy, by why.
func (self *takeoutWalking) leave(kind TakeoutLeftKind, count int64) {
	if 0 < count {
		self.left[kind] += count
	}
}

// Counts one thing that is left out and keeps its name for the person.
func (self *takeoutWalking) leaveNamed(kind TakeoutLeftKind, name string) {
	self.left[kind] += 1
	self.names = append(self.names, &takeoutUnread{name: name, left: kind})
}

// Records one thing that couldn't be read, and why.
func (self *takeoutWalking) unread(key string, name string, err error) {
	self.say(&takeoutUnread{key: key, name: name, reason: err.Error()})
}

// Records that several things below a key couldn't be read.
func (self *takeoutWalking) missing(below string, name string, count int64, err error) {
	self.say(&takeoutUnread{key: below, name: name, reason: err.Error(), many: true, count: count})
}

// Marks what is below a key as unknown, so that the copy keeps what it has there, without telling the person.
func (self *takeoutWalking) unknown(below string) {
	self.say(&takeoutUnread{key: below, many: true, quiet: true})
}

// Once for each: a try begins with what the one before it said (passed), and comes to the same again.
func (self *takeoutWalking) say(said *takeoutUnread) {
	if !slices.ContainsFunc(self.unreads, func(unread *takeoutUnread) bool {
		return unread.key == said.key && unread.name == said.name && unread.many == said.many && unread.quiet == said.quiet
	}) {
		self.unreads = append(self.unreads, said)
	}
}

// What of a try's unreads still holds for the next one, which passes over everything up to last. What is behind it is
// looked at again.
func (self *takeoutWalking) passed(last string, started bool) []*takeoutUnread {
	return slices.DeleteFunc(slices.Clone(self.unreads), func(unread *takeoutUnread) bool {
		return !started || unread.key == "" || last < unread.key
	})
}

// Walks every section in order, each once more from its beginning where the network was away, visiting nothing twice. What
// the sections leave out and couldn't look into goes into counted as they say it, a whole part that goes on failing among
// it.
func (self *Takeout) walkAll(ctx context.Context, running *takeoutRunning, sections []takeoutSection, counted *takeoutCount, visit func(section takeoutSection, item *takeoutItem) error) error {
	last, started := "", false
	for _, section := range sections {
		sectionLast, sectionStarted := "", false
		tryCount, toldCount, stopped := 0, 0, false
		walking := &takeoutWalking{}
		onVisit := func(item *takeoutItem) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if sectionStarted && item.key <= sectionLast {
				// an earlier try had it
				return nil
			}
			if !sectionStarted && started && item.key <= last {
				return errTakeoutOrder
			}
			self.countUnknown(counted, walking.unreads[toldCount:])
			toldCount = len(walking.unreads)
			if err := visit(section, item); err != nil {
				stopped = true
				return err
			}
			sectionLast, sectionStarted = item.key, true
			last, started = item.key, true
			return nil
		}
		if err := self.attempt(ctx, running, func() error {
			for {
				*walking = takeoutWalking{left: map[TakeoutLeftKind]int64{}, onVisit: onVisit, unreads: walking.passed(sectionLast, sectionStarted)}
				toldCount = 0
				err := section.walk(ctx, walking)
				if err == nil {
					return nil
				}
				refused := (*TakeoutError)(nil)
				if stopped || ctx.Err() != nil || takeoutAway(err) || errors.As(err, &refused) || errors.Is(err, errTakeoutOrder) {
					return err
				}
				if tryCount += 1; self.settings.tryCount <= tryCount {
					// the other parts go on, and the copy says that this one didn't
					walking.missing(takeoutKey(section.partKind(), ""), "", 0, err)
					return nil
				}
				if !self.pause(ctx, self.settings.firstWait) {
					return ctx.Err()
				}
			}
		}); err != nil {
			return err
		}
		self.countUnknown(counted, walking.unreads)
		self.countWalked(counted, section.partKind(), walking)
	}
	return nil
}

// Has counted know what can't be told, before what follows it in the walk is compared.
func (self *Takeout) countUnknown(counted *takeoutCount, unreads []*takeoutUnread) {
	for _, unread := range unreads {
		switch {
		case unread.key == "":
		case !unread.many:
			counted.keys[unread.key] = true
		case !slices.Contains(counted.below, unread.key):
			counted.below = append(counted.below, unread.key)
		}
	}
}

// Adds what a section's walk said.
func (self *Takeout) countWalked(counted *takeoutCount, kind TakeoutPartKind, walking *takeoutWalking) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for left, count := range walking.left {
		counted.left[left] += count
	}
	for _, named := range walking.names {
		named.kind = kind
		counted.names = append(counted.names, named)
	}
	for _, unread := range walking.unreads {
		if unread.quiet {
			continue
		}
		unread.kind = kind
		counted.unreads = append(counted.unreads, unread)
		switch {
		case !unread.many:
			counted.left[TakeoutLeftUnread] += 1
		case unread.name == "":
			counted.part(kind).Unread = true
		}
	}
}
