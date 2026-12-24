//go:build !ios_extension

// The messages agents have just read, each parsed once (DESIGN-THIRD-PASS §53.4's mail body row; R-MANY-2, R-MANY-3):
// what MailClient.ReadForAgent keeps of a message, in memory and only there.
//
//	kept     a message as its read left it, for KeptDuration from that read: the next window of a long body, or another
//	         agent's read, parses nothing. The read comes after the caller's own look at the message's entry, which
//	         reads the repo's erasures afresh each time (MailView.Entry), so an erased message is not served, and what
//	         was kept of it goes at once (forget)
//	joined   callers that need a message at once wait for one read of it (WorkJoin)
//	memory   what is kept and what the reads in flight may hold come to MemoryMaxByteCount at most, for the device. A
//	         read counts as ReadByteCount until its parts are known. The oldest kept message makes room for a read, and
//	         where nothing is left to let go the read waits, in the order the reads came
//	trust    a kept message is what its parts say and no more. Its entry, flags, trust mark and label are each call's
//	         own, as are the run's taint, its count and its receipts, which the tools apply before its first byte
//
// Safe for concurrent use: stateLock is never held across a read or a wait.

package sidecar

import (
	"context"
	"slices"
	"sync"
	"time"
)

// What an agent's read of a message may hold in memory.
type MailAgentReadSettings struct {
	// The most bytes the kept messages and the reads in flight hold on the device: 32 MiB, the run page cache's.
	MemoryMaxByteCount int64
	// What a read counts for until its parts are known: 2 MiB, a blob's 1 MiB in memory (EvsSettings'
	// DeltaBaseMemoryByteCount) and the parts it decodes.
	ReadByteCount int64
	// How long a message is kept from its read: 2 minutes, long enough to read a long one window by window. Zero keeps
	// none.
	KeptDuration time.Duration
}

// The device's figures.
func DefaultMailAgentReadSettings() *MailAgentReadSettings {
	return &MailAgentReadSettings{
		MemoryMaxByteCount: 32 * 1024 * 1024,
		ReadByteCount:      2 * 1024 * 1024,
		KeptDuration:       2 * time.Minute,
	}
}

// What a kept message counts for beside its text: its headers, attachments and the entry itself.
const mailKeptReadByteCount = 4 * 1024

// Which message, read how: the bounds a read's parts are cut and rendered to are part of it.
type mailReadKey struct {
	repoId Id
	month  MailYearMonth
	id     Id
	// the invitation part's bound, and the HTML extractor's settings, a *FetchExtractSettings
	calendarMaxByteCount int
	extract              any
}

// What a message's content gives a read, whoever asks: every read's at once, so nobody changes it.
type mailMessageRead struct {
	parsed  *MailParsed
	headers []*MailReadHeader
	// only the app learns it (MailReadResult)
	listMail bool

	// An agent's read alone fills the rest (harness_mail_read.go). The body, and whether the walk reached one: where it
	// did not, the read's own text stands for it.
	body     string
	hasBody  bool
	fromHtml bool
	// the first text/calendar part, and whether one stood past its bound
	calendar    []byte
	calendarCut bool
}

// What the message counts for while it is kept.
func (self *mailMessageRead) byteCount() int64 {
	return int64(len(self.parsed.Text)+len(self.body)+len(self.calendar)) + mailKeptReadByteCount
}

// One message kept.
type mailKeptRead struct {
	read *mailMessageRead
	// ends its time early
	stop func() bool
}

// See the file header.
type mailKeptReads struct {
	settings *MailAgentReadSettings
	clock    Clock
	joins    *WorkJoin[mailReadKey, *mailMessageRead]

	stateLock sync.Mutex
	keyKept   map[mailReadKey]*mailKeptRead
	// the kept keys, the one read longest ago first
	keys []mailReadKey
	// what the kept messages and the reads in flight count for, and how many reads that is
	byteCount int64
	readCount int
	// the reads waiting for room, in the order they came, each woken once its room is counted
	waiting []chan struct{}
	closed  bool
}

// The device's kept messages, none yet.
func newMailKeptReads(settings *MailAgentReadSettings, clock Clock) *mailKeptReads {
	if settings == nil {
		settings = DefaultMailAgentReadSettings()
	}
	return &mailKeptReads{
		settings: settings,
		clock:    clockOrReal(clock),
		joins:    NewWorkJoin[mailReadKey, *mailMessageRead](),
		keyKept:  map[mailReadKey]*mailKeptRead{},
	}
}

// key's message: the kept one, else load's, which every caller waiting for key shares.
func (self *mailKeptReads) read(ctx context.Context, key mailReadKey, load func(ctx context.Context) (*mailMessageRead, error)) (*mailMessageRead, error) {
	if read := self.keptRead(key); read != nil {
		return read, nil
	}
	read, _, err := self.joins.Do(ctx, key, func(ctx context.Context) (*mailMessageRead, error) {
		if read := self.keptRead(key); read != nil {
			// a read that ended as this one came to it
			return read, nil
		}
		if err := self.takeRoom(ctx); err != nil {
			return nil, err
		}
		var read *mailMessageRead
		// deferred, so a read that fails or panics gives its room back
		defer func() { self.endRead(key, read) }()
		var err error
		read, err = load(ctx)
		return read, err
	})
	return read, err
}

// The message kept under key, nil for none.
func (self *mailKeptReads) keptRead(key mailReadKey) *mailMessageRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept := self.keyKept[key]; kept != nil {
		return kept.read
	}
	return nil
}

// Counts a read in, once there is room for it.
func (self *mailKeptReads) takeRoom(ctx context.Context) error {
	turn := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.waiting) == 0 && self.startWithLock() {
			return nil
		}
		turn := make(chan struct{})
		self.waiting = append(self.waiting, turn)
		return turn
	}()
	if turn == nil {
		return nil
	}
	select {
	case <-turn:
		return nil
	case <-ctx.Done():
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if index := slices.Index(self.waiting, turn); 0 <= index {
		self.waiting = slices.Delete(self.waiting, index, index+1)
	} else {
		// its room came as it left
		self.endWithLock()
	}
	return ctx.Err()
}

// Counts one read in where it fits, the oldest kept messages let go for it. One alone always fits, however low the
// limit is set.
func (self *mailKeptReads) startWithLock() bool {
	for 0 < len(self.keys) && self.settings.MemoryMaxByteCount < self.byteCount+self.settings.ReadByteCount {
		self.forgetWithLock(self.keys[0])
	}
	if 0 < self.readCount && self.settings.MemoryMaxByteCount < self.byteCount+self.settings.ReadByteCount {
		return false
	}
	self.readCount += 1
	self.byteCount += self.settings.ReadByteCount
	return true
}

// Counts one read out, and in the ones waiting that now fit.
func (self *mailKeptReads) endWithLock() {
	self.readCount -= 1
	self.byteCount -= self.settings.ReadByteCount
	for 0 < len(self.waiting) && self.startWithLock() {
		close(self.waiting[0])
		self.waiting = self.waiting[1:]
	}
}

// Ends a read: its message kept for its time where it has one, and its room given to the next.
func (self *mailKeptReads) endRead(key mailReadKey, read *mailMessageRead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	defer self.endWithLock()
	if read == nil || self.closed || self.settings.KeptDuration <= 0 || self.settings.MemoryMaxByteCount < read.byteCount() {
		return
	}
	self.forgetWithLock(key)
	kept := &mailKeptRead{read: read}
	kept.stop = self.clock.AfterFunc(self.settings.KeptDuration, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.keyKept[key] == kept {
			self.forgetWithLock(key)
		}
	})
	self.keyKept[key] = kept
	self.keys = append(self.keys, key)
	self.byteCount += read.byteCount()
	// this read's own room is still counted, and goes as this returns
	for 0 < len(self.keys) && self.settings.MemoryMaxByteCount < self.byteCount-self.settings.ReadByteCount {
		self.forgetWithLock(self.keys[0])
	}
}

// Lets key's message go, where one is kept.
func (self *mailKeptReads) forgetWithLock(key mailReadKey) {
	kept := self.keyKept[key]
	if kept == nil {
		return
	}
	kept.stop()
	delete(self.keyKept, key)
	self.keys = slices.DeleteFunc(self.keys, func(other mailReadKey) bool { return other == key })
	self.byteCount -= kept.read.byteCount()
}

// Lets go what is kept of a message the mailbox no longer holds, erased or gone, in whichever repo it was.
func (self *mailKeptReads) forget(month MailYearMonth, id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, key := range slices.Clone(self.keys) {
		if key.month == month && key.id == id {
			self.forgetWithLock(key)
		}
	}
}

// forget, for messages repoId's erasures name, whatever their months.
func (self *mailKeptReads) forgetErased(repoId Id, ids []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, key := range slices.Clone(self.keys) {
		if key.repoId == repoId && slices.Contains(ids, key.id) {
			self.forgetWithLock(key)
		}
	}
}

// Lets every message go and keeps none from here on: the client's binding is gone.
func (self *mailKeptReads) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	for _, key := range slices.Clone(self.keys) {
		self.forgetWithLock(key)
	}
}
