//go:build !ios_extension

// §15.7's message list as a person sees it (R-MAIL-13, D-MAIL-16; MAIL-M7-06): a mailbox's i/ entries and the group
// messages its r/ references name, with f/'s flags merged in, newest first, a page at a time. It reads only through
// mailStore, so a daemon, an app that mirrors i/ in full and head-reads m/ (§18.4), and a page Worker list alike; it
// decides no label and looks nothing up, every value being what ingest sealed (D-MAIL-14).
//
// The view works a month at a time, newest first. A month's order is built once and kept between pages: each entry's
// time, id, spam_score and where its record sits, read off the record without decoding the rest, about 40 bytes, and
// its merged flags, about 72, so a month of n messages costs about 112·n bytes while it is kept and a page decodes
// only its own entries. CachedMonthCount months and CachedSegmentCount segments are kept, so a mailbox of 100,000
// messages pages within §18.4's budget whatever its size, a month being what one view holds. A list asked from its
// first page reads afresh; later pages page the months as they read, so a page never repeats or skips an entry
// because a write landed between pages. Invalidate drops what is kept, for a caller that hears of a write.
//
// Within a month the order is time, newest first, then id as bytes, highest first (MAIL-FORMAT.md). A message id
// has one entry: of two, the view keeps the mailbox's own over a group's, then the first in segment order, so a group
// cannot shadow a mailbox's message and a writer's lost answer cannot show a message twice. An entry whose time is not
// its segment's month, a record that does not parse, a reference that does not match its path, an op that breaks
// MAIL-FORMAT.md, and a segment or a reference that does not open (mailStoreUnopened) are passed over and counted in
// Unreadable, never shown and never an error: they are what a broken or hostile writer leaves, and one must not hide the
// rest.
//
// Away from the store's holder (§11.11's list row; D-EVS-76) a view a person reads (PassAway) lists what this device
// read: an i/ or f/ segment or a reference that a listing shows and the cache cannot give, one another device wrote as
// the holder went away, is passed over and counted in Unreadable too, so one the device had no time to read does not
// hide the mail it did. A message such a segment may hold is on the holder, not absent, and a page that would show
// nothing says the holder is away.
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// IndexEntry's spam_score, which a list filters on before it decodes anything else.
const mailIndexEntrySpamScoreField protowire.Number = 14

// The most a reader takes of an r/ reference, a MailGroupRef of two 16-byte ids, with room for a newer writer's
// fields. A format value.
const mailGroupRefReadMaxByteCount = 1024

var (
	// No entry for that id in that month.
	ErrMailViewEntryAbsent = errors.New("mail view: no such entry")
	// No entry for that id in what reads of that month, a part of which does not: absent for a person's screen, and no
	// proof that the message is gone.
	errMailViewMonthPart = fmt.Errorf("%w in what reads of its month", ErrMailViewEntryAbsent)
	// A list asked for a folder the view does not have, or a label folder with no label.
	ErrMailViewArgsInvalid = errors.New("mail view: invalid list")
)

// Which messages a list shows. Every folder but trash leaves out what is in trash, and Inbox and Archive leave out
// spam: trash, then spam, take precedence over the archive label, as over Inbox (QD-1477).
type MailFolder int

const (
	// Every message not in trash.
	MailFolderAll MailFolder = iota
	// Not spam, not sent and not archived.
	MailFolderInbox
	// Labeled sent.
	MailFolderSent
	// Spam: a person's spam verdict, or with no verdict a spam_score at or past SpamScoreThreshold.
	MailFolderSpam
	// In trash.
	MailFolderTrash
	// Carrying MailListArgs.Label.
	MailFolderLabel
	// Labeled archive and not spam (MailLabelArchive): what a person archived out of Inbox, kept.
	MailFolderArchive
)

// A place in the list: the last entry a page showed.
type MailListCursor struct {
	Time uint64
	Id   Id
}

// What a list asks.
type MailListArgs struct {
	Folder MailFolder
	// With MailFolderLabel.
	Label string
	// Entries after this one in the list's order; nil starts at the newest, reading afresh.
	After *MailListCursor
	// At most this many; non-positive takes PageEntryCount.
	Limit int
	// The months to list alone, for a caller that holds the others' entries as they stand; nil lists every month.
	reads func(month MailYearMonth) bool
}

// One message as a list shows it.
type MailViewEntry struct {
	// The repo the message is in: the mailbox, or the group repo its r/ reference names, whose m/ holds it.
	RepoId Id
	Entry  *protocol.IndexEntry
	Flags  *MailFlags
	// spam by the person's verdict, else by spam_score against SpamScoreThreshold.
	Spam bool
	// A deposit waiting in a read-only repo, a downgrade's grace's (mail_grace.go): built as ingest would write it, its
	// flags those ingest would set, and written nowhere yet (MailWaitingViewEntries).
	Waiting bool
}

// One page.
type MailListPage struct {
	Entries []*MailViewEntry
	// Where the next page starts; nil after the last.
	Next *MailListCursor
	// Records, references and ops passed over in the months this page read: see the file header.
	Unreadable int
}

// What a view reads.
type MailViewArgs struct {
	// The mailbox's repo id and its store.
	MailboxId Id
	Mailbox   mailStore
	// A group repo's store, by repo id: where an r/ reference's message is. nil passes every reference over.
	Groups func(ctx context.Context, repoId Id) (mailStore, error)
	// The mailbox's clock on this device, which sees every op the view reads; nil when nothing here writes flags.
	Hlc *MailHlc
	// Whether a month passes over what only the store's holder, away, can give (the file header), for a list a person
	// reads. An IMAP session leaves it false: its client takes a message missing from a folder as expunged.
	PassAway bool
	Settings *MailStoreSettings
}

// Where an entry is, and what a list orders and filters it by. 40 bytes.
type mailViewKey struct {
	time    uint64
	id      Id
	segment uint32
	// The repo: 0 the mailbox, else MailViewArgs' order of the month's group repos, from 1.
	source    uint16
	record    uint16
	spamScore uint16
}

// One month's order and flags.
type mailViewMonth struct {
	month MailYearMonth
	// Newest first.
	keys []mailViewKey
	// Indexes into keys, by id.
	byId []uint32
	// The repo of each source, the mailbox first.
	sources []Id
	flags   *mailFlagMerger
	// Passed over while building.
	unreadable int
	// The group repos that the references name and that this device couldn't read.
	unreadGroupIds []Id
	// What its messages say of files, and whom the person wrote to, where the view keeps them (mail_file_names.go);
	// nil elsewhere.
	files  map[Id]*mailFileRow
	sentTo map[uint64]bool
	// Why a segment or a reference was passed over that only the store's holder, away, can give; nil where none was.
	away error
}

// The key of id, false where the month has none.
func (self *mailViewMonth) key(id Id) (mailViewKey, bool) {
	index, found := slices.BinarySearchFunc(self.byId, id, func(position uint32, target Id) int {
		return mailIdCompare(self.keys[position].id, target)
	})
	if !found {
		return mailViewKey{}, false
	}
	return self.keys[self.byId[index]], true
}

// A segment's bytes, kept to decode a page's entries.
type mailViewSegment struct {
	source  Id
	month   MailYearMonth
	n       uint32
	content []byte
	// Each record's bytes, which alias content, so an entry is decoded without walking the records before it: a mail
	// app reads a whole folder at each of its commands.
	records [][]byte
}

// source's segment n of month, holding content.
func newMailViewSegment(source Id, month MailYearMonth, n uint32, content []byte) *mailViewSegment {
	self := &mailViewSegment{source: source, month: month, n: n, content: content}
	// what stands before bytes that do not parse
	mailSegmentRecords(content, func(index int, record []byte) error {
		self.records = append(self.records, record)
		return nil
	})
	return self
}

// A mailbox's list. See the file header.
type MailView struct {
	args *MailViewArgs
	// Set before its first read, for the search's join alone.
	keepsFiles bool

	stateLock sync.Mutex
	// The months as the first page found them, newest first, nil until a list reads them.
	monthNames []MailYearMonth
	// Months and segments kept, least recently used first.
	months   []*mailViewMonth
	segments []*mailViewSegment
	// Signed message tombstones survive cache invalidation.
	erased map[Id]*mailErasedView
}

// A view over args' stores, holding nothing until it lists.
func NewMailView(args *MailViewArgs) *MailView {
	return &MailView{args: args, erased: map[Id]*mailErasedView{}}
}

// Drops every kept month and segment, so the next call reads afresh.
func (self *MailView) Invalidate() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.monthNames = nil
	self.months = nil
	self.segments = nil
}

// Drops one month, as a caller that wrote to it does.
func (self *MailView) InvalidateMonth(month MailYearMonth) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.months = slices.DeleteFunc(self.months, func(kept *mailViewMonth) bool { return kept.month == month })
	self.segments = slices.DeleteFunc(self.segments, func(kept *mailViewSegment) bool { return kept.month == month })
}

// One page of a folder, newest first. See the file header.
func (self *MailView) List(ctx context.Context, args *MailListArgs) (*MailListPage, error) {
	if args.Folder < MailFolderAll || MailFolderArchive < args.Folder || (args.Folder == MailFolderLabel) != (args.Label != "") {
		return nil, ErrMailViewArgsInvalid
	}
	limit := args.Limit
	if limit <= 0 {
		limit = max(1, self.args.Settings.PageEntryCount)
	}
	if args.After == nil {
		self.Invalidate()
	}
	reads := args.reads
	if reads == nil {
		reads = func(MailYearMonth) bool { return true }
	}
	monthNames, err := self.listMonths(ctx)
	if err != nil {
		return nil, err
	}
	page := &MailListPage{Entries: []*MailViewEntry{}}
	var away error
	masks := map[Id]*mailErasedView{}
	listed := []MailYearMonth{}
	for _, monthName := range monthNames {
		if (args.After == nil || monthName <= MailYearMonthOf(args.After.Time)) && reads(monthName) {
			listed = append(listed, monthName)
		}
	}
	ahead := newMailMonthsAhead(ctx, self, listed)
	defer ahead.close()
	for index, monthName := range listed {
		month, err := ahead.month(index)
		if err != nil {
			return nil, err
		}
		page.Unreadable += month.unreadable
		away = cmp.Or(away, month.away)
		position := 0
		if args.After != nil && MailYearMonthOf(args.After.Time) == monthName {
			// the first key past the cursor in the list's order
			position, _ = slices.BinarySearchFunc(month.keys, *args.After, func(key mailViewKey, cursor MailListCursor) int {
				return -cmp.Or(cmp.Compare(key.time, cursor.Time), mailIdCompare(key.id, cursor.Id))
			})
			if position < len(month.keys) && month.keys[position].time == args.After.Time && month.keys[position].id == args.After.Id {
				position += 1
			}
		}
		invalidate := false
		for ; position < len(month.keys) && len(page.Entries) < limit; position += 1 {
			key := month.keys[position]
			if !self.inFolder(args, key, month.flags.flags(key.id)) {
				continue
			}
			entry, err := self.decode(ctx, month, key)
			if err != nil {
				return nil, err
			}
			if entry == nil {
				page.Unreadable += 1
				continue
			}
			// A later page can still hold an old segment. Check the signed erasure
			// ref once per source before returning its rows or their cursors.
			mask, seen := masks[entry.RepoId]
			if !seen {
				mask, err = self.readErased(ctx, entry.RepoId)
				if err != nil {
					return nil, err
				}
				masks[entry.RepoId] = mask
			}
			if mask != nil {
				if _, erased := mask.erased(key.id); erased {
					invalidate = true
					continue
				}
				if gone, err := self.uncheckedGone(ctx, mask, entry.RepoId, key.id); err != nil {
					return nil, err
				} else if gone {
					continue
				}
			}
			page.Entries = append(page.Entries, entry)
			if len(page.Entries) == limit && (position+1 < len(month.keys) || monthName != monthNames[len(monthNames)-1]) {
				page.Next = &MailListCursor{Time: key.time, Id: key.id}
			}
		}
		if invalidate {
			self.InvalidateMonth(monthName)
		}
		if len(page.Entries) == limit {
			break
		}
	}
	if len(page.Entries) == 0 && away != nil {
		return nil, away
	}
	return page, nil
}

// One message, by its IndexEntry's month and id: ErrMailViewEntryAbsent where the month holds none. A month kept
// from before the entry was written is read again once.
func (self *MailView) Entry(ctx context.Context, month MailYearMonth, id Id) (*MailViewEntry, error) {
	viewMonth, key, err := self.find(ctx, month, id)
	if err != nil {
		return nil, err
	}
	entry, err := self.decode(ctx, viewMonth, key)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, ErrMailViewEntryAbsent
	}
	return entry, nil
}

// One message's flags, as Entry finds it.
func (self *MailView) Flags(ctx context.Context, month MailYearMonth, id Id) (*MailFlags, error) {
	viewMonth, key, err := self.find(ctx, month, id)
	if err != nil {
		return nil, err
	}
	return viewMonth.flags.flags(key.id), nil
}

// The repo of one message, for what asks only whether it still stands. ErrMailViewEntryAbsent where it does not: its month
// read whole without it, or a tombstone of the mailbox's or of seenIn's, the repo it was last seen in, zero for none, names
// it. errMailViewMonthPart, which is one too, where part of the month does not read and nothing says that it was erased.
func (self *MailView) entryRepo(ctx context.Context, month MailYearMonth, id Id, seenIn Id) (Id, error) {
	viewMonth, key, err := self.find(ctx, month, id)
	if err == nil {
		return viewMonth.sources[key.source], nil
	}
	if !errors.Is(err, errMailViewMonthPart) {
		return Id{}, err
	}
	for _, repoId := range []Id{self.args.MailboxId, seenIn} {
		if repoId == (Id{}) {
			continue
		}
		mask, maskErr := self.readErased(ctx, repoId)
		if maskErr != nil || mask == nil {
			// it does not read either, which says nothing of the message
			continue
		}
		if _, erased := mask.erased(id); erased {
			return Id{}, ErrMailViewEntryAbsent
		}
	}
	return Id{}, err
}

// The month holding id, read again once when a kept month does not.
func (self *MailView) find(ctx context.Context, month MailYearMonth, id Id) (*mailViewMonth, mailViewKey, error) {
	var away, absent error
	for attempt := 0; attempt < 2; attempt += 1 {
		viewMonth, err := self.month(ctx, month)
		if err != nil {
			return nil, mailViewKey{}, err
		}
		if key, ok := viewMonth.key(id); ok {
			mask, err := self.readErased(ctx, viewMonth.sources[key.source])
			if err != nil {
				return nil, mailViewKey{}, err
			}
			if mask != nil {
				if _, erased := mask.erased(id); erased {
					self.InvalidateMonth(month)
					return nil, mailViewKey{}, ErrMailViewEntryAbsent
				}
				if gone, err := self.uncheckedGone(ctx, mask, viewMonth.sources[key.source], id); err != nil {
					return nil, mailViewKey{}, err
				} else if gone {
					return nil, mailViewKey{}, ErrMailViewEntryAbsent
				}
			}
			return viewMonth, key, nil
		}
		away, absent = viewMonth.away, ErrMailViewEntryAbsent
		if viewMonth.unreadable != 0 {
			absent = errMailViewMonthPart
		}
		self.InvalidateMonth(month)
	}
	return nil, mailViewKey{}, cmp.Or(away, absent)
}

// Whether a message is in the list's folder.
func (self *MailView) inFolder(args *MailListArgs, key mailViewKey, flags *MailFlags) bool {
	return mailFolderHolds(args, flags, self.spam(key, flags))
}

// Whether a message with flags, spam or not as MailView.spam decides, is in the list's folder: the folders' one rule,
// which IMAP's MOVE and COPY read as well (mail_imap_store.go). Trash first, then spam, take precedence over the
// archive label, as over Inbox.
func mailFolderHolds(args *MailListArgs, flags *MailFlags, spam bool) bool {
	if args.Folder == MailFolderTrash {
		return flags.Trash
	}
	if flags.Trash {
		return false
	}
	switch args.Folder {
	case MailFolderInbox:
		return !spam && !flags.HasLabel(MailLabelSent) && !flags.HasLabel(MailLabelArchive)
	case MailFolderSent:
		return flags.HasLabel(MailLabelSent)
	case MailFolderSpam:
		return spam
	case MailFolderLabel:
		return flags.HasLabel(args.Label)
	case MailFolderArchive:
		return !spam && flags.HasLabel(MailLabelArchive)
	}
	return true
}

// A person's verdict, else their spam model's, else spam_score against the threshold (§15.9).
func (self *MailView) spam(key mailViewKey, flags *MailFlags) bool {
	if flags.VerdictSpam || flags.VerdictNotSpam {
		return flags.VerdictSpam
	}
	if flags.SpamModel != "" {
		return true
	}
	return self.args.Settings.SpamScoreThreshold <= uint32(key.spamScore)
}

// The months holding mail, newest first: the mailbox's i/ and r/ months, as the first page read them.
func (self *MailView) listMonths(ctx context.Context) ([]MailYearMonth, error) {
	self.stateLock.Lock()
	monthNames := self.monthNames
	self.stateLock.Unlock()
	if monthNames != nil {
		return monthNames, nil
	}
	monthNames = []MailYearMonth{}
	for _, family := range []string{mailIndexFamily, mailGroupRefFamily} {
		names, err := self.args.Mailbox.List(ctx, family)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if month, ok := ParseMailYearMonth(name); ok && !slices.Contains(monthNames, month) {
				monthNames = append(monthNames, month)
			}
		}
	}
	slices.SortFunc(monthNames, func(a MailYearMonth, b MailYearMonth) int { return cmp.Compare(b, a) })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.monthNames == nil {
		self.monthNames = monthNames
	}
	return self.monthNames, nil
}

// A month's order and flags, kept or built.
func (self *MailView) month(ctx context.Context, month MailYearMonth) (*mailViewMonth, error) {
	if kept := self.keptMonth(month); kept != nil {
		return kept, nil
	}
	built, err := self.buildMonth(ctx, month)
	if err != nil {
		return nil, err
	}
	self.keepMonth(built)
	return built, nil
}

// The month as kept, now the most recently used; nil where the view keeps none.
func (self *MailView) keptMonth(month MailYearMonth) *mailViewMonth {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for index, viewMonth := range self.months {
		if viewMonth.month == month {
			self.months = append(append(self.months[:index:index], self.months[index+1:]...), viewMonth)
			return viewMonth
		}
	}
	return nil
}

// Keeps built as the most recently used month, in place of one of its name.
func (self *MailView) keepMonth(built *mailViewMonth) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.months = append(slices.DeleteFunc(self.months, func(viewMonth *mailViewMonth) bool { return viewMonth.month == built.month }), built)
	if keep := max(1, self.args.Settings.CachedMonthCount); keep < len(self.months) {
		self.months = slices.Clone(self.months[len(self.months)-keep:])
	}
}

// One list's months in its order. The first two are read alone: a page seldom ends where a month does, and a whole
// month that did not fill it says that the folder is sparse. From the third on, MonthAheadCount more are read beside
// the one the list is at. For the one goroutine that lists.
type mailMonthsAhead struct {
	ctx     context.Context
	cancel  context.CancelFunc
	view    *MailView
	names   []MailYearMonth
	reads   []chan *mailMonthRead
	running sync.WaitGroup
}

// What a read ahead ended with: the month, or why it could not be read.
type mailMonthRead struct {
	month *mailViewMonth
	err   error
}

// Reads nothing until month is called. The caller calls close once its list ends.
func newMailMonthsAhead(ctx context.Context, view *MailView, names []MailYearMonth) *mailMonthsAhead {
	aheadCtx, cancel := context.WithCancel(ctx)
	return &mailMonthsAhead{ctx: aheadCtx, cancel: cancel, view: view, names: names, reads: make([]chan *mailMonthRead, len(names))}
}

// The month at index, which the list calls for in order.
func (self *mailMonthsAhead) month(index int) (*mailViewMonth, error) {
	count := self.view.args.Settings.MonthAheadCount
	if index < 2 || count <= 0 {
		return self.view.month(self.ctx, self.names[index])
	}
	for next := index; next < len(self.names) && next <= index+count; next += 1 {
		if self.reads[next] == nil {
			self.start(next)
		}
	}
	read := <-self.reads[index]
	if read.err != nil {
		return nil, read.err
	}
	// kept as the list comes to it, so months read ahead push out none it is still at
	self.view.keepMonth(read.month)
	return read.month, nil
}

// Reads the month at index on a goroutine of its own, from the kept months where it is one of them. The answer waits in
// reads until the list comes to it.
func (self *mailMonthsAhead) start(index int) {
	read := make(chan *mailMonthRead, 1)
	self.reads[index] = read
	self.running.Add(1)
	go func() {
		defer self.running.Done()
		month := self.view.keptMonth(self.names[index])
		var err error
		if month == nil {
			month, err = self.view.buildMonth(self.ctx, self.names[index])
		}
		read <- &mailMonthRead{month: month, err: err}
	}()
}

// Ends the reads the list has no more use for, and waits for them.
func (self *mailMonthsAhead) close() {
	self.cancel()
	self.running.Wait()
}

// Reads a month: its i/ segments, its r/ references and their group repos' segments, then the f/ ops of each.
func (self *MailView) buildMonth(ctx context.Context, month MailYearMonth) (*mailViewMonth, error) {
	viewMonth := &mailViewMonth{month: month, keys: []mailViewKey{}, sources: []Id{self.args.MailboxId}}
	if self.keepsFiles {
		viewMonth.files, viewMonth.sentTo = map[Id]*mailFileRow{}, map[uint64]bool{}
	}
	// the mailbox's own entries
	if err := self.readKeys(ctx, viewMonth, self.args.Mailbox, 0, nil); err != nil {
		return nil, err
	}
	// group messages its r/ references name, each group read once
	references, err := self.readReferences(ctx, viewMonth)
	if err != nil {
		return nil, err
	}
	groupStores := []mailStore{nil}
	if self.args.Groups != nil {
		groupIds := []Id{}
		for _, repoId := range references {
			if !slices.Contains(groupIds, repoId) {
				groupIds = append(groupIds, repoId)
			}
		}
		slices.SortFunc(groupIds, mailIdCompare)
		for _, repoId := range groupIds {
			if len(viewMonth.sources) == 1<<16 {
				break
			}
			// a group this device cannot read hides only its own messages, counted, never the mailbox's
			store, err := self.args.Groups(ctx, repoId)
			if err != nil {
				viewMonth.unreadable += 1
				viewMonth.unreadGroupIds = append(viewMonth.unreadGroupIds, repoId)
				continue
			}
			source := uint16(len(viewMonth.sources))
			keyCount := len(viewMonth.keys)
			if err := self.readKeys(ctx, viewMonth, store, source, func(id Id) bool { return references[id] == repoId }); err != nil {
				viewMonth.keys = viewMonth.keys[:keyCount]
				viewMonth.unreadable += 1
				viewMonth.unreadGroupIds = append(viewMonth.unreadGroupIds, repoId)
				continue
			}
			viewMonth.sources = append(viewMonth.sources, repoId)
			groupStores = append(groupStores, store)
		}
	}
	// one entry an id: the mailbox's before a group's, then the first in segment order
	slices.SortFunc(viewMonth.keys, func(a mailViewKey, b mailViewKey) int {
		return cmp.Or(mailIdCompare(a.id, b.id), cmp.Compare(a.source, b.source), cmp.Compare(a.segment, b.segment), cmp.Compare(a.record, b.record))
	})
	viewMonth.keys = slices.CompactFunc(viewMonth.keys, func(a mailViewKey, b mailViewKey) bool { return a.id == b.id })
	slices.SortFunc(viewMonth.keys, func(a mailViewKey, b mailViewKey) int {
		return -cmp.Or(cmp.Compare(a.time, b.time), mailIdCompare(a.id, b.id))
	})
	viewMonth.keys = slices.Clip(viewMonth.keys)
	viewMonth.byId = make([]uint32, len(viewMonth.keys))
	for index := range viewMonth.byId {
		viewMonth.byId[index] = uint32(index)
	}
	slices.SortFunc(viewMonth.byId, func(a uint32, b uint32) int {
		return mailIdCompare(viewMonth.keys[a].id, viewMonth.keys[b].id)
	})
	// flags: the mailbox's ops on every message, a group's only on its own
	for source, store := range groupStores {
		if source == 0 {
			store = self.args.Mailbox
		}
		merger := viewMonth.flags
		accept := func(id Id) bool {
			key, ok := viewMonth.key(id)
			return ok && (source == 0 || int(key.source) == source)
		}
		if merger == nil {
			merger = newMailFlagMerger(accept)
			viewMonth.flags = merger
		}
		merger.accept = accept
		if err := self.readOps(ctx, viewMonth, store, merger); err != nil {
			if source == 0 {
				return nil, err
			}
			viewMonth.unreadable += 1
		}
	}
	viewMonth.flags.accept = nil
	if self.args.Hlc != nil {
		self.args.Hlc.Observe(viewMonth.flags.lastHlc)
	}
	return viewMonth, nil
}

// Whether err says that only the store's holder, away, can give what was read, and the month passes it over (the file
// header), which is then noted.
func (self *MailView) passAway(viewMonth *mailViewMonth, err error) bool {
	if !self.args.PassAway || !errors.Is(err, ErrEvsHolderOffline) {
		return false
	}
	viewMonth.away = err
	return true
}

// Adds the keys of store's i/ segments of the month that accept takes, every one when nil.
func (self *MailView) readKeys(ctx context.Context, viewMonth *mailViewMonth, store mailStore, source uint16, accept func(id Id) bool) error {
	numbers, err := mailListSegments(ctx, store, MailIndexDirectory(viewMonth.month))
	if err != nil {
		return err
	}
	for _, n := range numbers {
		if 1<<32 <= n {
			viewMonth.unreadable += 1
			continue
		}
		segment, _, err := store.Read(ctx, MailIndexPath(viewMonth.month, n), mailIndexSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if mailStoreUnopened(err) || self.passAway(viewMonth, err) {
			viewMonth.unreadable += 1
			continue
		}
		if err != nil {
			return err
		}
		walkErr := mailSegmentRecords(segment, func(index int, record []byte) error {
			if MailIndexSegmentMaxEntryCount <= index {
				return ErrMailSegmentInvalid
			}
			id, timeMillis, ok := mailIndexRecordKey(record)
			if !ok || MailYearMonthOf(timeMillis) != viewMonth.month {
				viewMonth.unreadable += 1
				return nil
			}
			if accept != nil && !accept(id) {
				return nil
			}
			viewMonth.keys = append(viewMonth.keys, mailViewKey{
				time: timeMillis, id: id, segment: uint32(n), source: source, record: uint16(index),
				spamScore: mailIndexRecordSpamScore(record),
			})
			if self.keepsFiles {
				viewMonth.noteFiles(source, id, record)
			}
			return nil
		})
		if walkErr != nil {
			viewMonth.unreadable += 1
		}
	}
	return nil
}

// spam_score off an IndexEntry's bytes, the last winning, held to 1,000: a reader takes more as 1,000
// (MAIL-FORMAT.md). 0 where it is absent or malformed.
func mailIndexRecordSpamScore(record []byte) uint16 {
	score := uint64(0)
	for 0 < len(record) {
		number, wireType, tagByteCount := protowire.ConsumeTag(record)
		if tagByteCount < 0 {
			return 0
		}
		record = record[tagByteCount:]
		if number == mailIndexEntrySpamScoreField && wireType == protowire.VarintType {
			value, valueByteCount := protowire.ConsumeVarint(record)
			if valueByteCount < 0 {
				return 0
			}
			score = value
			record = record[valueByteCount:]
			continue
		}
		valueByteCount := protowire.ConsumeFieldValue(number, wireType, record)
		if valueByteCount < 0 {
			return 0
		}
		record = record[valueByteCount:]
	}
	return uint16(min(score, mailSpamScoreMax))
}

// The month's r/ references: each group message's id and its group repo, from references whose bytes match their
// paths.
func (self *MailView) readReferences(ctx context.Context, viewMonth *mailViewMonth) (map[Id]Id, error) {
	references := map[Id]Id{}
	directory := mailGroupRefFamily + "/" + viewMonth.month.String()
	shards, err := self.args.Mailbox.List(ctx, directory)
	if errors.Is(err, ErrEvsPathAbsent) {
		return references, nil
	}
	if err != nil {
		return nil, err
	}
	slices.Sort(shards)
	for _, shard := range shards {
		names, err := self.args.Mailbox.List(ctx, directory+"/"+shard)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		for _, name := range names {
			decoded, err := evsTokenEncoding.DecodeString(name)
			if err != nil || len(decoded) != len(Id{}) || MailShard(name) != shard || strings.ToLower(name) != name {
				viewMonth.unreadable += 1
				continue
			}
			messageId := Id(decoded)
			content, _, err := self.args.Mailbox.Read(ctx, MailGroupRefPath(viewMonth.month, messageId), mailGroupRefReadMaxByteCount)
			if errors.Is(err, ErrEvsPathAbsent) {
				continue
			}
			if mailStoreUnopened(err) || self.passAway(viewMonth, err) {
				viewMonth.unreadable += 1
				continue
			}
			if err != nil {
				return nil, err
			}
			reference := &protocol.MailGroupRef{}
			if proto.Unmarshal(content, reference) != nil || !bytes.Equal(reference.GetMessageId(), decoded) ||
				len(reference.GetRepoId()) != len(Id{}) {
				viewMonth.unreadable += 1
				continue
			}
			references[messageId] = Id(reference.GetRepoId())
		}
	}
	return references, nil
}

// Merges every op of store's f/ segments of the month into merger.
func (self *MailView) readOps(ctx context.Context, viewMonth *mailViewMonth, store mailStore, merger *mailFlagMerger) error {
	numbers, err := mailListSegments(ctx, store, MailFlagDirectory(viewMonth.month))
	if err != nil {
		return err
	}
	for _, n := range numbers {
		segment, _, err := store.Read(ctx, MailFlagPath(viewMonth.month, n), mailFlagSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if mailStoreUnopened(err) || self.passAway(viewMonth, err) {
			viewMonth.unreadable += 1
			continue
		}
		if err != nil {
			return err
		}
		invalidBefore := merger.invalidCount
		if merger.addSegment(segment) != nil {
			viewMonth.unreadable += 1
		}
		viewMonth.unreadable += merger.invalidCount - invalidBefore
	}
	return nil
}

// A key's entry with its flags, or nil where its record no longer decodes as the key read it.
func (self *MailView) decode(ctx context.Context, viewMonth *mailViewMonth, key mailViewKey) (*MailViewEntry, error) {
	repoId := viewMonth.sources[key.source]
	segment, err := self.segment(ctx, viewMonth, key)
	if err != nil {
		return nil, err
	}
	entry := mailViewDecodeEntry(segment, key)
	if entry == nil {
		return nil, nil
	}
	flags := viewMonth.flags.flags(key.id)
	return &MailViewEntry{RepoId: repoId, Entry: entry, Flags: flags, Spam: self.spam(key, flags)}, nil
}

// Decodes the exact record of a previously read key. The segment is immutable.
func mailViewDecodeEntry(segment *mailViewSegment, key mailViewKey) *protocol.IndexEntry {
	if len(segment.records) <= int(key.record) {
		return nil
	}
	decoded := &protocol.IndexEntry{}
	if proto.Unmarshal(segment.records[key.record], decoded) != nil || !bytes.Equal(decoded.GetId(), key.id[:]) || decoded.GetTime() != key.time {
		return nil
	}
	return decoded
}

// A search can use an entry the list kept. Never fill a cache, touch its eviction order, refresh flags or ask the
// store which messages exist because of a hit. Segment and month evictions are independent.
func (self *MailView) retainedEntry(repoId Id, month MailYearMonth, id Id) *protocol.IndexEntry {
	if self == nil || self.knownErased(repoId, id) {
		return nil
	}
	self.stateLock.Lock()
	months := slices.Clone(self.months)
	segments := slices.Clone(self.segments)
	self.stateLock.Unlock()
	for _, kept := range months {
		if kept.month != month {
			continue
		}
		key, ok := kept.key(id)
		if !ok || kept.sources[key.source] != repoId {
			return nil
		}
		for _, segment := range segments {
			if segment.source == repoId && segment.month == month && segment.n == key.segment {
				return mailViewDecodeEntry(segment, key)
			}
		}
		return nil
	}
	// A segment may outlive its month's key table. Check the record id and time again when decoding.
	for _, segment := range segments {
		if segment.source != repoId || segment.month != month {
			continue
		}
		var entry *protocol.IndexEntry
		mailSegmentRecords(segment.content, func(index int, record []byte) error {
			found, millis, ok := mailIndexRecordKey(record)
			if !ok || found != id || MailYearMonthOf(millis) != month {
				return nil
			}
			decoded := &protocol.IndexEntry{}
			if proto.Unmarshal(record, decoded) == nil && bytes.Equal(decoded.GetId(), id[:]) && decoded.GetTime() == millis {
				entry = decoded
			}
			return errMailViewRecordFound
		})
		if entry != nil {
			return entry
		}
	}
	return nil
}

// Stops a segment walk at the record sought.
var errMailViewRecordFound = errors.New("mail view: record found")

// A key's segment, kept or read.
func (self *MailView) segment(ctx context.Context, viewMonth *mailViewMonth, key mailViewKey) (*mailViewSegment, error) {
	repoId := viewMonth.sources[key.source]
	kept := func() *mailViewSegment {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for index, segment := range self.segments {
			if segment.source == repoId && segment.month == viewMonth.month && segment.n == key.segment {
				self.segments = append(append(self.segments[:index:index], self.segments[index+1:]...), segment)
				return segment
			}
		}
		return nil
	}()
	if kept != nil {
		return kept, nil
	}
	store := self.args.Mailbox
	if key.source != 0 {
		// a group this device cannot read now leaves its message out of the page, as buildMonth does
		var err error
		if self.args.Groups == nil {
			return &mailViewSegment{}, nil
		}
		if store, err = self.args.Groups(ctx, repoId); err != nil {
			return &mailViewSegment{}, nil
		}
	}
	content, _, err := store.Read(ctx, MailIndexPath(viewMonth.month, uint64(key.segment)), mailIndexSegmentReadMaxByteCount)
	if errors.Is(err, ErrEvsPathAbsent) || mailStoreUnopened(err) || (err != nil && key.source != 0) {
		return &mailViewSegment{}, nil
	}
	if err != nil {
		return nil, err
	}
	segment := newMailViewSegment(repoId, viewMonth.month, key.segment, content)
	if keep := self.args.Settings.CachedSegmentCount; 0 < keep {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.segments = append(self.segments, segment)
		if keep < len(self.segments) {
			self.segments = slices.Clone(self.segments[len(self.segments)-keep:])
		}
	}
	return segment, nil
}

// The verified tombstones of one source, brought up to date even for a cached page.
// A transient read error withholds the page. Memory-only stores without an erasure ref have no tombstones.
// Away from the store's holder (D-EVS-76) the page is masked by the tombstones this view read before, or else by those
// this device's cache keeps from an earlier read, the app's last run's among them, and is withheld where neither holds
// every one the device has learned of.
func (self *MailView) readErased(ctx context.Context, repoId Id) (*mailErasedView, error) {
	store, err := self.sourceStore(ctx, repoId)
	if err != nil {
		return nil, err
	}
	reader, ok := store.(interface {
		Erasures(context.Context, uint64) ([]*EvsErasure, error)
	})
	if !ok {
		return nil, nil
	}
	self.stateLock.Lock()
	mask := self.erased[repoId]
	if mask == nil {
		mask = newMailErasedView()
		self.erased[repoId] = mask
	}
	self.stateLock.Unlock()
	_, err = mask.refresh(ctx, reader.Erasures)
	if !errors.Is(err, ErrEvsHolderOffline) {
		return mask, err
	}
	learner, ok := store.(interface{ learnedErasureVersion() (uint64, error) })
	if !ok {
		return mask, err
	}
	holds := func() bool {
		learned, learnErr := learner.learnedErasureVersion()
		return learnErr == nil && mask.holdsThrough(learned)
	}
	if holds() {
		return mask, nil
	}
	offline, isOffline := EvsHolderOfflineOf(err)
	cache, caches := store.(interface {
		cachedErasures(offline *EvsHolderOfflineError) ([]*EvsErasure, error)
	})
	if !isOffline || !caches {
		return mask, err
	}
	kept := func(context.Context, uint64) ([]*EvsErasure, error) { return cache.cachedErasures(offline) }
	if _, cacheErr := mask.refresh(ctx, kept); cacheErr != nil || !holds() {
		return mask, err
	}
	return mask, nil
}

// Whether a committed ERASE names a message: in the mailbox, or in a group's repo that its month, as this device reads it
// now, refers to.
func (self *MailView) Erased(ctx context.Context, month MailYearMonth, id Id) (bool, error) {
	repoIds := []Id{self.args.MailboxId}
	viewMonth, err := self.month(ctx, month)
	if err != nil {
		return false, err
	}
	for _, repoId := range viewMonth.sources {
		if !slices.Contains(repoIds, repoId) {
			repoIds = append(repoIds, repoId)
		}
	}
	for _, repoId := range repoIds {
		mask, err := self.readErased(ctx, repoId)
		if err != nil {
			return false, err
		}
		if mask != nil {
			if _, erased := mask.erased(id); erased {
				return true, nil
			}
		}
	}
	return false, nil
}

// The store of the repo a row's message is in.
func (self *MailView) sourceStore(ctx context.Context, repoId Id) (mailStore, error) {
	if repoId == self.args.MailboxId {
		return self.args.Mailbox, nil
	}
	if self.args.Groups == nil {
		return nil, ErrMailViewEntryAbsent
	}
	return self.args.Groups(ctx, repoId)
}

// Whether a row's message opens no more though nobody can vouch for the ERASE that names it: not shown, as after any
// erasure. A search asks no store, so it may still find one, which then does not open.
func (self *MailView) uncheckedGone(ctx context.Context, mask *mailErasedView, repoId Id, id Id) (bool, error) {
	if _, named := mask.uncheckedMessage(id); !named {
		return false, nil
	}
	store, err := self.sourceStore(ctx, repoId)
	if err != nil {
		return false, err
	}
	return mask.uncheckedGone(ctx, store, id)
}

// Checks only the previously synced erasure ref, for joins whose query must select no reads.
func (self *MailView) knownErased(repoId Id, id Id) bool {
	self.stateLock.Lock()
	mask := self.erased[repoId]
	self.stateLock.Unlock()
	if mask == nil {
		return false
	}
	_, erased := mask.erased(id)
	return erased
}
