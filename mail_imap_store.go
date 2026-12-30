//go:build !ios_extension

// What IMAP sees of a member's mailbox (R-MAIL-1, R-MAIL-13, D-MAIL-5, D-MAIL-11, §2.18; MAIL-M8-06): the folders
// INBOX, Sent, Trash, Spam, Archive and one a label, each a snapshot of MailView's list with local UIDs
// (mail_imap_uid.go), each message's flags, size and date, its raw bytes on FETCH, and STORE, MOVE and COPY as f/ ops
// through MailFlagWriter, so a client's \Seen reaches every device. It decides nothing: every flag and label is what f/
// holds and every entry what ingest sealed.
//
//	INBOX    MailFolderInbox: not spam, not sent, not archived, not in trash
//	Sent     MailFolderSent, \Sent
//	Trash    MailFolderTrash, \Trash
//	Spam     MailFolderSpam, \Junk
//	Archive  MailFolderArchive, \Archive (RFC 6154): the archive label, not spam and not in trash (QD-1477)
//	<label>  MailFolderLabel for each of the person's own labels a message carries, under its own name; one of
//	         MAIL-FORMAT.md's labels with a meaning of its own, which its folder above shows, one that would read as
//	         one of the five above, and one that holds the hierarchy delimiter or a control character are not shown
//	flags    \Seen is MAIL_FLAG_SEEN and \Flagged MAIL_FLAG_FLAGGED; \Deleted is MAIL_FLAG_TRASH outside Trash, so
//	         deleting a message moves it to Trash, where §15.7's 30-day shred applies, and inside Trash clearing it
//	         restores the message. Nothing here erases: ERASE is erasure's own (§15.7), and its hint reaches the
//	         store through MailLocalPurge
//	move     MOVE and COPY as the f/ ops that put a message in the destination (Transfer), one push for them all:
//	         into Archive the archive label set, into Trash trash set, into INBOX the archive label cleared; a MOVE
//	         then clears what still holds the message where it was, the archive label out of Archive or trash out of
//	         Trash, so a message moved out of Archive loses the label and one moved there from Trash leaves trash. A
//	         message is in its folders by its flags, so a COPY makes no second message: COPY is into Archive alone,
//	         and archives. A move into Sent, Spam or a label's folder, a COPY anywhere else, and one whose ops would
//	         leave a message out of the destination, or for a MOVE still where it was, refuse, and nothing is
//	         written: no move makes a sent copy or a verdict, so nothing leaves Sent or Spam but into Trash. A message
//	         no longer where the client saw it is passed over, as the next poll expunges it
//	FETCH    a message's bytes in a blob (Body), which a session reads its sections from at offsets, so no FETCH
//	         holds a message whole (R-EVS-14, owner decision 815; mail_imap_fetch.go)
//
// Erasure (MailLocalPurge): PurgeMail tombstones each message in the UID store, so no folder shows it or gives it a
// UID again, and wakes every selected session to expunge it. A read of a purged message's bytes refuses, as the
// mailbox's own reads do: its keys are gone, and the store never holds a copy of its own, so it can resurrect
// nothing (§2.18). A copy a client made before is beyond recall, which §2.18 discloses.
//
// The store holds no message: each folder's snapshot is its keys, entries and flags, read again at a Select, Poll or
// Idle wake once the mailbox moved since a session last read it, the months alone that did. While its head, its erasure
// notes and its waiting changes stand, and no group's mail is referenced in it, whose own repo moves by itself, the
// snapshot a session still holds is every session's: a client's each command asks, and the lists of a folder of 50,000
// messages are 12 MB. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// No folder by that name.
	ErrMailImapFolderAbsent = errors.New("mail imap: no such folder")
	// A folder holds more messages than MailImapSettings.FolderMaxMessageCount, or the UIDs ran out.
	ErrMailImapFolderTooLarge = errors.New("mail imap: the folder holds more than the store lists")
	ErrMailImapUidsExhausted  = errors.New("mail imap: the folder's UIDs are exhausted")
	// The message was purged here: its keys are gone.
	ErrMailImapMessagePurged = errors.New("mail imap: the message was erased")
	// A flag change the store does not make.
	ErrMailImapFlagRefused = errors.New("mail imap: that flag is not stored")
	// A MOVE or COPY the store does not make: see the file header's move row.
	ErrMailImapMoveRefused = errors.New("mail imap: that move is not made here")
)

// The five folders every mailbox has.
const (
	MailImapFolderInbox   = "INBOX"
	MailImapFolderSent    = "Sent"
	MailImapFolderTrash   = "Trash"
	MailImapFolderSpam    = "Spam"
	MailImapFolderArchive = "Archive"
	// The hierarchy delimiter IMAP's LIST names; no folder here nests.
	MailImapDelimiter = '/'
)

// The flags IMAP clients see.
const (
	MailImapFlagSeen    = `\Seen`
	MailImapFlagFlagged = `\Flagged`
	MailImapFlagDeleted = `\Deleted`
)

// The store's tunables.
type MailImapSettings struct {
	// The most messages one folder lists: 100,000, a mailbox of §18.4's size. A larger folder refuses Select
	// rather than showing part of itself.
	FolderMaxMessageCount int
	// The most bytes a message's raw read takes: 64 MiB, past every tier's mail_inbound_message_bytes.
	BodyMaxByteCount int
	// Tombstones kept, the oldest going first: 65,536.
	TombstoneMaxCount int
	// The most bytes a UID file decodes: 32 MiB, room for a folder at FolderMaxMessageCount.
	UidFileMaxByteCount int
	// The most label folders listed: 1,000.
	LabelFolderMaxCount int
}

// The defaults, a fresh value each call.
func DefaultMailImapSettings() *MailImapSettings {
	return &MailImapSettings{
		FolderMaxMessageCount: 100000,
		BodyMaxByteCount:      64 * 1024 * 1024,
		TombstoneMaxCount:     64 * 1024,
		UidFileMaxByteCount:   32 * 1024 * 1024,
		LabelFolderMaxCount:   1000,
	}
}

// One folder as LIST shows it.
type MailImapFolder struct {
	Name string
	// \Sent, \Trash, \Junk or \Archive, or "" for INBOX and a label.
	SpecialUse string
}

// One message as a folder's snapshot holds it.
type MailImapMessage struct {
	Uid   uint32
	Key   MailImapKey
	Entry *protocol.IndexEntry
	Flags *MailFlags
	Spam  bool
}

// The message's IMAP flags, sorted: \Seen, \Flagged, and \Deleted for a message in trash.
func (self *MailImapMessage) ImapFlags() []string {
	flags := []string{}
	if self.Flags != nil {
		if self.Flags.Seen {
			flags = append(flags, MailImapFlagSeen)
		}
		if self.Flags.Flagged {
			flags = append(flags, MailImapFlagFlagged)
		}
		if self.Flags.Trash {
			flags = append(flags, MailImapFlagDeleted)
		}
	}
	slices.Sort(flags)
	return flags
}

// The message's INTERNALDATE: its reception, as its entry holds it.
func (self *MailImapMessage) InternalDate() time.Time {
	return time.UnixMilli(int64(self.Entry.GetTime())).UTC()
}

// The message's RFC822.SIZE, as its entry holds it.
func (self *MailImapMessage) Size() uint64 {
	return self.Entry.GetSize()
}

// One folder's snapshot: its messages in UID order.
type MailImapSnapshot struct {
	Folder   string
	Validity uint32
	Next     uint32
	Messages []*MailImapMessage
	// where the mailbox stood as the folder was read, nil where a later read cannot tell whether it moved
	mark *mailImapMark
}

// Where a mailbox stands: between two equal marks nothing was written that a folder shows.
type mailImapMark struct {
	head evsHeadMark
	// the erasure ref's version the view read through
	erasedThrough uint64
	// the purges this store made, which its mailbox may not hold yet
	purges uint64
}

// One folder as its sessions share it.
type mailImapFolderKept struct {
	// held by the one that reads the folder, so sessions that ask together read it once
	turn chan struct{}
	// the newest snapshot that has a mark, while a session holds it: under turn
	snapshot weak.Pointer[MailImapSnapshot]
}

// What NewMailImapStore builds on.
type MailImapStoreArgs struct {
	// The member's mailbox and its store.
	MailboxId Id
	Mailbox   mailStore
	// A group repo's store, by id, where an r/ reference's message is. nil hides group messages.
	Groups func(ctx context.Context, repoId Id) (mailStore, error)
	// The mailbox's clock on this device, which every flag op is clocked by.
	Hlc *MailHlc
	// This device, which signs every flag op it writes.
	SidecarId Id
	// Told the months whose flags the store changed, whose lists kept elsewhere are then out of date. nil tells none.
	Flagged func(months []MailYearMonth)
	// The mail component's sealed directory: the UID state goes under its imap/.
	State SidecarStore
	// Nil: real time.
	Clock Clock
	// Nil: DefaultMailStoreSettings.
	StoreSettings *MailStoreSettings
	// Nil: DefaultMailImapSettings.
	Settings *MailImapSettings
}

// See the file header.
type MailImapStore struct {
	mailboxId Id
	mailbox   mailStore
	groups    func(ctx context.Context, repoId Id) (mailStore, error)
	view      *MailView
	flags     *MailFlagWriter
	uids      *mailImapUids
	flagged   func(months []MailYearMonth)
	settings  *MailImapSettings
	// rises at each purge and each flag write here, so a selected session's wait wakes to expunge or to fetch
	// the change
	revision *MonitorValue[uint64]

	stateLock   sync.Mutex
	folderKepts map[string]*mailImapFolderKept
	purgeCount  uint64
}

var _ MailLocalPurge = (*MailImapStore)(nil)

// A store over args' mailbox.
func NewMailImapStore(args *MailImapStoreArgs) (*MailImapStore, error) {
	if args == nil || args.Mailbox == nil || args.State == nil || args.Hlc == nil || args.MailboxId == (Id{}) || args.SidecarId == (Id{}) {
		return nil, errors.New("mail imap: a store needs its mailbox, its sealed directory, its clock and its sidecar")
	}
	storeSettings := args.StoreSettings
	if storeSettings == nil {
		storeSettings = DefaultMailStoreSettings()
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailImapSettings()
	}
	state, err := args.State.Directory("imap", "")
	if err != nil {
		return nil, err
	}
	return &MailImapStore{
		mailboxId: args.MailboxId,
		mailbox:   args.Mailbox,
		groups:    args.Groups,
		view: NewMailView(&MailViewArgs{
			MailboxId: args.MailboxId,
			Mailbox:   args.Mailbox,
			Groups:    args.Groups,
			Hlc:       args.Hlc,
			Settings:  storeSettings,
		}),
		flags:    NewMailFlagWriter(args.Mailbox, args.Hlc, args.SidecarId, storeSettings),
		uids:     newMailImapUids(state, clockOrReal(args.Clock), settings),
		flagged:  args.Flagged,
		settings: settings,
		revision: NewMonitorValue(uint64(0)),

		folderKepts: map[string]*mailImapFolderKept{},
	}, nil
}

// The list a folder name reads, false for a name no folder has.
func (self *MailImapStore) folderArgs(name string) (*MailListArgs, bool) {
	switch {
	case strings.EqualFold(name, MailImapFolderInbox):
		return &MailListArgs{Folder: MailFolderInbox}, true
	case name == MailImapFolderSent:
		return &MailListArgs{Folder: MailFolderSent}, true
	case name == MailImapFolderTrash:
		return &MailListArgs{Folder: MailFolderTrash}, true
	case name == MailImapFolderSpam:
		return &MailListArgs{Folder: MailFolderSpam}, true
	case name == MailImapFolderArchive:
		return &MailListArgs{Folder: MailFolderArchive}, true
	case mailImapLabelFolderValid(name):
		return &MailListArgs{Folder: MailFolderLabel, Label: name}, true
	}
	return nil, false
}

// Whether a label may be a folder: a person's own, not one of the five, nor INBOX in any case, with no delimiter or
// control character.
func mailImapLabelFolderValid(label string) bool {
	if label == "" || mailLabelHasMeaning(label) || strings.EqualFold(label, MailImapFolderInbox) || label == MailImapFolderSent ||
		label == MailImapFolderTrash || label == MailImapFolderSpam || label == MailImapFolderArchive ||
		strings.ContainsRune(label, MailImapDelimiter) {
		return false
	}
	for _, r := range label {
		if r < ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// Every message of a list, newest first, bounded by FolderMaxMessageCount. One page of the view holds them all, since
// each page reads the mailbox's erasure notes at its store: at a person's page of 50, a folder of 50,000 messages would
// ask a thousand times, and a client's every command reads its folder again.
func (self *MailImapStore) listAll(ctx context.Context, args *MailListArgs) ([]*MailViewEntry, error) {
	entries := []*MailViewEntry{}
	page := &MailListArgs{Folder: args.Folder, Label: args.Label, Limit: self.settings.FolderMaxMessageCount + 1, reads: args.reads}
	for {
		listed, err := self.view.List(ctx, page)
		if err != nil {
			return nil, err
		}
		entries = append(entries, listed.Entries...)
		if self.settings.FolderMaxMessageCount < len(entries) {
			return nil, ErrMailImapFolderTooLarge
		}
		if listed.Next == nil {
			return entries, nil
		}
		page.After = listed.Next
	}
}

// The folders LIST shows: the five, then every one of the person's own labels a message carries, sorted.
func (self *MailImapStore) Folders(ctx context.Context) ([]*MailImapFolder, error) {
	folders := []*MailImapFolder{
		{Name: MailImapFolderInbox},
		{Name: MailImapFolderSent, SpecialUse: `\Sent`},
		{Name: MailImapFolderTrash, SpecialUse: `\Trash`},
		{Name: MailImapFolderSpam, SpecialUse: `\Junk`},
		{Name: MailImapFolderArchive, SpecialUse: `\Archive`},
	}
	self.view.Invalidate()
	entries, err := self.listAll(ctx, &MailListArgs{Folder: MailFolderAll})
	if err != nil {
		return nil, err
	}
	labels := []string{}
	for _, entry := range entries {
		for _, label := range entry.Flags.Labels {
			if mailImapLabelFolderValid(label) && !slices.Contains(labels, label) && len(labels) < self.settings.LabelFolderMaxCount {
				labels = append(labels, label)
			}
		}
	}
	slices.Sort(labels)
	for _, label := range labels {
		folders = append(folders, &MailImapFolder{Name: label})
	}
	return folders, nil
}

// The folder of that name as its sessions share it, made at its first use.
func (self *MailImapStore) folder(name string) *mailImapFolderKept {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.folderKepts[name]
	if kept == nil {
		kept = &mailImapFolderKept{turn: make(chan struct{}, 1)}
		self.folderKepts[name] = kept
	}
	return kept
}

// Where the mailbox stands now, nil where the store cannot tell or this device has a change waiting for the store's
// holder, which shows here before the mailbox holds it; and with it whether a path, or anything below it, may have moved
// since last was read, everything where last is nil.
func (self *MailImapStore) markNow(ctx context.Context, last *MailImapSnapshot) (*mailImapMark, func(path string) bool) {
	moves, ok := self.mailbox.(mailStoreMoves)
	if !ok {
		return nil, nil
	}
	mark := &mailImapMark{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		mark.purges = self.purgeCount
	}()
	for _, family := range []string{mailIndexFamily, mailFlagFamily, mailGroupRefFamily} {
		if queued, err := mailStoreHolderOf(self.mailbox).queuedPaths(ctx, family); err != nil || 0 < len(queued) {
			return nil, nil
		}
	}
	erased, err := self.view.readErased(ctx, self.mailboxId)
	if err != nil {
		return nil, nil
	}
	if erased != nil {
		mark.erasedThrough = erased.readThrough()
	}
	var since *evsHeadMark
	if last != nil {
		since = &last.mark.head
	}
	_, moved, head, err := moves.listMoves(ctx, mailIndexFamily, since, nil)
	if err != nil || head == nil {
		return nil, nil
	}
	mark.head = *head
	return mark, moved
}

// Whether the mailbox references no group's message, whose entry and flags its group's repo holds.
func (self *MailImapStore) holdsAllItLists(ctx context.Context) bool {
	if self.groups == nil {
		return true
	}
	months, err := self.mailbox.List(ctx, mailGroupRefFamily)
	return errors.Is(err, ErrEvsPathAbsent) || (err == nil && len(months) == 0)
}

// The folder's snapshot as the mailbox stands now: every message it lists with its UID, a message new to the
// folder taking the next, oldest first, and one that left giving its UID up. A purged message is never shown. No one
// edits a snapshot it gave: while nothing moved it gives the same one again, and it reads the months alone that did.
func (self *MailImapStore) Select(ctx context.Context, folder string) (*MailImapSnapshot, error) {
	args, ok := self.folderArgs(folder)
	if !ok {
		return nil, ErrMailImapFolderAbsent
	}
	if strings.EqualFold(folder, MailImapFolderInbox) {
		folder = MailImapFolderInbox
	}
	kept := self.folder(folder)
	select {
	case kept.turn <- struct{}{}:
		defer func() { <-kept.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	last := kept.snapshot.Value()
	// before the read, so what is written during it moves the mailbox past the snapshot's mark
	mark, moved := self.markNow(ctx, last)
	if last != nil && mark != nil && *last.mark == *mark {
		return last, nil
	}
	messages := []*MailImapMessage{}
	if last != nil && mark != nil && last.mark.erasedThrough == mark.erasedThrough && last.mark.purges == mark.purges {
		// the months nothing touched, as the last snapshot holds them
		stands := map[MailYearMonth]bool{}
		args.reads = func(month MailYearMonth) bool {
			stood, ok := stands[month]
			if !ok {
				stood = !moved(MailIndexDirectory(month)) && !moved(MailFlagDirectory(month)) && !moved(mailGroupRefFamily+"/"+month.String())
				stands[month] = stood
			}
			return !stood
		}
		for _, message := range last.Messages {
			if !args.reads(message.Key.Month) {
				messages = append(messages, message)
			}
		}
	}
	entries, err := self.listAll(ctx, args)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		key := MailImapKey{RepoId: entry.RepoId, Month: MailYearMonthOf(entry.Entry.GetTime()), Id: mailEntryId(entry.Entry)}
		messages = append(messages, &MailImapMessage{Key: key, Entry: entry.Entry, Flags: entry.Flags, Spam: entry.Spam})
	}
	if self.settings.FolderMaxMessageCount < len(messages) {
		return nil, ErrMailImapFolderTooLarge
	}
	// oldest first, so new messages take rising UIDs in arrival order
	slices.SortFunc(messages, func(a *MailImapMessage, b *MailImapMessage) int {
		return cmp.Or(cmp.Compare(a.Entry.GetTime(), b.Entry.GetTime()), mailIdCompare(a.Key.Id, b.Key.Id))
	})
	keys := make([]MailImapKey, len(messages))
	for index, message := range messages {
		keys[index] = message.Key
	}
	assignment, err := self.uids.Assign(folder, keys)
	if err != nil {
		return nil, err
	}
	snapshot := &MailImapSnapshot{Folder: folder, Validity: assignment.Validity, Next: assignment.Next}
	for index, message := range messages {
		uid := assignment.Uids[index]
		if uid == 0 {
			continue
		}
		if message.Uid != uid {
			// a message of the last snapshot may be another session's to read
			numbered := *message
			numbered.Uid = uid
			message = &numbered
		}
		snapshot.Messages = append(snapshot.Messages, message)
	}
	slices.SortFunc(snapshot.Messages, func(a *MailImapMessage, b *MailImapMessage) int { return cmp.Compare(a.Uid, b.Uid) })
	if mark != nil && self.holdsAllItLists(ctx) {
		snapshot.mark = mark
		kept.snapshot = weak.Make(snapshot)
	}
	return snapshot, nil
}

// The message's raw bytes, as received, bounded by BodyMaxByteCount, in a blob the caller reads at offsets and closes:
// at most a budget of it in memory and the rest in the sealed store, never the message whole (R-EVS-14, owner
// decision 815). A purged message refuses, and so does one whose keys the mailbox no longer holds.
func (self *MailImapStore) Body(ctx context.Context, message *MailImapMessage) (*Blob, error) {
	tombstoned, err := self.uids.Tombstoned(message.Key)
	if err != nil {
		return nil, err
	}
	if tombstoned {
		return nil, ErrMailImapMessagePurged
	}
	store := self.mailbox
	if message.Key.RepoId != self.mailboxId {
		if self.groups == nil {
			return nil, ErrMailImapMessagePurged
		}
		if store, err = self.groups(ctx, message.Key.RepoId); err != nil {
			return nil, err
		}
	}
	raw, _, err := store.ReadBlob(ctx, MailMessagePath(message.Key.Month, message.Key.Id), int64(self.settings.BodyMaxByteCount))
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, ErrMailImapMessagePurged
	}
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// Whether bodies can be read together.
func (self *MailImapStore) readsTogether() bool {
	_, ok := self.mailbox.(mailStoreTogether)
	return ok
}

// Bodies read together, those of the mailbox itself in as few reads as its store takes, one call after another.
type mailImapTogether struct {
	store    *MailImapStore
	together mailTogether
}

// A reader of bodies together, which the caller closes: for a store that readsTogether.
func (self *MailImapStore) together() *mailImapTogether {
	return &mailImapTogether{store: self, together: self.mailbox.(mailStoreTogether).together()}
}

// Body for each of messages.
func (self *mailImapTogether) bodies(ctx context.Context, messages []*MailImapMessage) ([]*Blob, []error) {
	store := self.store
	raws, errs := make([]*Blob, len(messages)), make([]error, len(messages))
	indexes, paths := []int{}, []string{}
	for index, message := range messages {
		if tombstoned, err := store.uids.Tombstoned(message.Key); err == nil && !tombstoned && message.Key.RepoId == store.mailboxId {
			indexes, paths = append(indexes, index), append(paths, MailMessagePath(message.Key.Month, message.Key.Id))
		}
	}
	for at, raw := range self.together.read(ctx, paths, int64(store.settings.BodyMaxByteCount)) {
		raws[indexes[at]] = raw
	}
	for index, message := range messages {
		if raws[index] == nil {
			raws[index], errs[index] = store.Body(ctx, message)
		}
	}
	return raws, errs
}

// One flag change a client stores.
type MailImapFlagChange struct {
	// \Seen, \Flagged or \Deleted.
	Flag string
	Set  bool
}

// Stores changes on messages of folder as f/ ops, one push for them all: \Seen and \Flagged as themselves,
// \Deleted as trash outside Trash and its clearing inside Trash. Setting \Deleted in Trash refuses, since nothing
// here erases. Any other flag refuses with ErrMailImapFlagRefused, and nothing is written.
func (self *MailImapStore) SetFlags(ctx context.Context, folder string, messages []*MailImapMessage, changes []*MailImapFlagChange) error {
	writes := []*MailFlagChange{}
	for _, change := range changes {
		var kind protocol.MailFlagKind
		switch change.Flag {
		case MailImapFlagSeen:
			kind = protocol.MailFlagKind_MAIL_FLAG_SEEN
		case MailImapFlagFlagged:
			kind = protocol.MailFlagKind_MAIL_FLAG_FLAGGED
		case MailImapFlagDeleted:
			if folder == MailImapFolderTrash && change.Set {
				return fmt.Errorf("%w: a message in Trash is erased by erasure alone", ErrMailImapFlagRefused)
			}
			kind = protocol.MailFlagKind_MAIL_FLAG_TRASH
		default:
			return fmt.Errorf("%w: %s", ErrMailImapFlagRefused, change.Flag)
		}
		for _, message := range messages {
			writes = append(writes, &MailFlagChange{Month: message.Key.Month, MessageId: message.Key.Id, Kind: kind, Set: change.Set})
		}
	}
	if len(writes) == 0 {
		return nil
	}
	if _, err := self.flags.Apply(ctx, writes); err != nil {
		return err
	}
	self.noteFlagged(writes)
	return nil
}

// Tells of the flag changes written: the sessions that wait on this store, and the host.
func (self *MailImapStore) noteFlagged(changes []*MailFlagChange) {
	self.revision.Update(func(revision uint64) uint64 { return revision + 1 })
	if self.flagged == nil {
		return
	}
	months := []MailYearMonth{}
	for _, change := range changes {
		if !slices.Contains(months, change.Month) {
			months = append(months, change.Month)
		}
	}
	self.flagged(months)
}

// Moves messages of folder from into folder to, or with move false copies them there (the file header's move row), in
// one push of the ops that change them, each message's flags read afresh, and answers to's snapshot after, where the
// messages took their UIDs: nil for no messages, and when to could not be listed, the move made all the same.
// ErrMailImapFolderAbsent for a name no folder has, and ErrMailImapMoveRefused for a move the header refuses, with
// nothing written.
func (self *MailImapStore) Transfer(ctx context.Context, from string, to string, messages []*MailImapMessage, move bool) (*MailImapSnapshot, error) {
	fromArgs, ok := self.folderArgs(from)
	if !ok {
		return nil, ErrMailImapFolderAbsent
	}
	toArgs, ok := self.folderArgs(to)
	if !ok {
		return nil, ErrMailImapFolderAbsent
	}
	if fromArgs.Folder == toArgs.Folder && fromArgs.Label == toArgs.Label {
		return nil, fmt.Errorf("%w: a message is in a folder once", ErrMailImapMoveRefused)
	}
	// what puts a message in to, and for a MOVE what takes it out of from where to's change leaves it there
	var into func(flags *MailFlags)
	switch toArgs.Folder {
	case MailFolderArchive:
		into = func(flags *MailFlags) { mailFlagsSetLabel(flags, MailLabelArchive, true) }
	case MailFolderTrash:
		into = func(flags *MailFlags) { flags.Trash = true }
	case MailFolderInbox:
		into = func(flags *MailFlags) { mailFlagsSetLabel(flags, MailLabelArchive, false) }
	}
	if into == nil || (!move && toArgs.Folder != MailFolderArchive) {
		return nil, fmt.Errorf("%w: a message moves into INBOX, Archive or Trash, and is copied into Archive alone", ErrMailImapMoveRefused)
	}
	var out func(flags *MailFlags)
	switch fromArgs.Folder {
	case MailFolderArchive:
		out = func(flags *MailFlags) { mailFlagsSetLabel(flags, MailLabelArchive, false) }
	case MailFolderTrash:
		out = func(flags *MailFlags) { flags.Trash = false }
	}
	if len(messages) == 0 {
		return nil, nil
	}
	self.view.Invalidate()
	changes := []*MailFlagChange{}
	for _, message := range messages {
		tombstoned, err := self.uids.Tombstoned(message.Key)
		if err != nil {
			return nil, err
		}
		if tombstoned {
			continue
		}
		current, err := self.view.Entry(ctx, message.Key.Month, message.Key.Id)
		if errors.Is(err, ErrMailViewEntryAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if current.RepoId != message.Key.RepoId || !mailFolderHolds(fromArgs, current.Flags, current.Spam) {
			// no longer where the client saw it
			continue
		}
		after := *current.Flags
		after.Labels = slices.Clone(current.Flags.Labels)
		into(&after)
		if move && out != nil && mailFolderHolds(fromArgs, &after, current.Spam) {
			out(&after)
		}
		if !mailFolderHolds(toArgs, &after, current.Spam) || (move && mailFolderHolds(fromArgs, &after, current.Spam)) {
			// the error names no folder, which may be a person's label (I-13)
			return nil, fmt.Errorf("%w: no op this store writes takes the message there from where it is", ErrMailImapMoveRefused)
		}
		if after.Trash != current.Flags.Trash {
			changes = append(changes, &MailFlagChange{
				Month: message.Key.Month, MessageId: message.Key.Id, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: after.Trash,
			})
		}
		if archived := after.HasLabel(MailLabelArchive); archived != current.Flags.HasLabel(MailLabelArchive) {
			changes = append(changes, &MailFlagChange{
				Month: message.Key.Month, MessageId: message.Key.Id, Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: archived, Label: MailLabelArchive,
			})
		}
	}
	if 0 < len(changes) {
		if _, err := self.flags.Apply(ctx, changes); err != nil {
			return nil, err
		}
		self.noteFlagged(changes)
	}
	// the move stands whether or not to lists now: a folder that does not only leaves the UIDs it took unnamed
	snapshot, selectErr := self.Select(ctx, to)
	if selectErr != nil {
		snapshot = nil
	}
	return snapshot, nil
}

// Sets or clears label among flags' sorted labels.
func mailFlagsSetLabel(flags *MailFlags, label string, set bool) {
	index, found := slices.BinarySearch(flags.Labels, label)
	switch {
	case set && !found:
		flags.Labels = slices.Insert(flags.Labels, index, label)
	case !set && found:
		flags.Labels = slices.Delete(flags.Labels, index, index+1)
	}
}

// See MailLocalPurge: tombstones the messages, so no folder shows them or gives them a UID again, and wakes every
// selected session to expunge them. Idempotent.
func (self *MailImapStore) PurgeMail(ctx context.Context, repoId Id, messageIds []Id) error {
	keys := make([]MailImapKey, 0, len(messageIds))
	for _, id := range messageIds {
		keys = append(keys, MailImapKey{RepoId: repoId, Id: id})
	}
	if err := self.uids.Purge(keys); err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.purgeCount += 1
	}()
	self.revision.Update(func(revision uint64) uint64 { return revision + 1 })
	return nil
}

// The store's revision and a channel that closes at the next purge or flag write here: what a selected
// session waits on between its polls, beside the mailbox's own hints.
func (self *MailImapStore) Revision() (uint64, chan struct{}) {
	return self.revision.Get()
}

// The member's mailbox as IMAP sees it, built at its first use over the binding and kept until the binding changes:
// ErrMailUnbound or ErrMailNoMailbox while there is none to read.
func (self *MailClient) ImapStore() (*MailImapStore, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	binding, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if store := self.imapStores[mailboxId]; store != nil {
		return store, nil
	}
	store, err := NewMailImapStore(&MailImapStoreArgs{
		MailboxId: mailboxId,
		Mailbox:   parts.store(mailboxId),
		Groups: func(ctx context.Context, repoId Id) (mailStore, error) {
			return parts.store(repoId), nil
		},
		Hlc:       NewMailHlc(self.flagClock(mailboxId)),
		SidecarId: self.sidecarId,
		Flagged: func(months []MailYearMonth) {
			for _, month := range months {
				self.invalidateMonth(mailboxId, month)
			}
		},
		State:         self.store,
		Clock:         self.clock,
		StoreSettings: self.settings.Store,
		Settings:      self.settings.Imap,
	})
	if err != nil {
		return nil, err
	}
	if self.standsWithLock(binding) {
		self.imapStores[mailboxId] = store
	}
	return store, nil
}

// Drops the view's kept month where the mailbox's ingest or a flag change wrote, so the next list reads it afresh, and
// raises IDLE's hint, which a paired device's poll hears of too (remoteRevision).
func (self *MailClient) invalidateMonth(repoId Id, month MailYearMonth) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if view := self.views[repoId]; view != nil {
			view.InvalidateMonth(month)
		}
	}()
	self.invalidateSearchJoin()
	// a message written here is IDLE's hint (mail_imap.go)
	self.imapHints.Update(func(revision uint64) uint64 { return revision + 1 })
}

// IDLE's hint: a revision that rises at each message this device's ingest writes, and once as the keys of the member's
// mail reach a device enrolled a moment ago (startSeatHint), and a channel that closes at the next.
func (self *MailClient) ImapHints() (uint64, chan struct{}) {
	return self.imapHints.Get()
}
