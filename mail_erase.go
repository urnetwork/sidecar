//go:build !ios_extension

// §15.7's erasure of mail (R-MAIL-5, D-MAIL-5, FS-13, FS-47; §11.12's closure, rekey and reconcile rows; MAIL-M7-16,
// and MAIL-M10-02 for a format-2 mailbox): an admin of a mailbox or a group repo destroys messages' keys, then re-keys
// every i/ segment that lists them, in parts that a refusal or a crash leaves resumable from what evs holds.
//
//	cut      in a format-2 mailbox, one where the network is in the format2 gate, the erasure's CUT on the mailbox's
//	         ref comes before everything below, and the search index's files holding the messages are rewritten
//	         before the i/ parts (mail_erase_index.go). A format-1 mailbox has neither
//	first    one ERASE takes each message's own keys, the slot of every retained version of its m/ path, and the slot
//	         of any deposit of it not yet consumed, so its body is gone at once and a deposit never brings it back
//	         (FS-13: ingest then consumes that deposit with no message). Its note names the messages by path
//	         (mail_erase_note.go). The m/ path is not removed: it stands as a version no key opens, so a reader that
//	         races the erasure still meets a conflict on it and writes nothing
//	rest     a message or a deposit written more often than an ERASE takes keys gives the first its newest version's
//	         and an even share of the older ones'. ERASEs of the same erasure then take the rest, a portion each
//	         (evs_erase_versions.go), before any part, and nothing says complete before the last of them
//	parts    then one part per whole i/ segment listing any of them (mail_erase_closure.go): a CLOSURE writes the
//	         segment again without their rows under a fresh key, and its ERASE destroys the replaced chain's keys.
//	         The last part's ERASE completes the erasure; one with no row in any segment is complete at its first.
//	         One whose parts ran with no segment left to carry complete, as when another step took its rows, ends by
//	         a completion ERASE in a format-2 mailbox (QD-1132, QD-1137; evs_erase_completion.go) unless evs's state
//	         shows it complete, and stays rewriting where evs does not take it. A format-1 mailbox has no completion
//	         ERASE, COMPLETION being format 2's flag (QD-1137), so there such an erasure reads done on this device
//	         alone once its pass left nothing, its deposits' inventory taken again first (settleFormat1)
//	left     where evs doesn't show a message's or a segment's oldest versions, what it shows goes and nothing says
//	         complete: the erasure stays rewriting, its state gives the time of the try (MailErasure.Unreached), each
//	         Resume tries again, and it holds up no other erasure, as none does that ends short with no time to try again
//	wait     a part evs refuses 429, past the eraser's closure rate, its turn or its day's allowance, stops the
//	         erasure there with the time to try again (retry_after_ms) and §11.13's estimate of its end: the rows
//	         still listed stay openable to key holders until their part commits, and the bodies are gone already
//	resume   Resume checks even completed erasures for bodies that raced their deposit-only ERASE (mail_erase_late.go),
//	         then finishes the parts of each open erasure, whoever began it, from evs alone:
//	         the erasure ref's ERASEs say which messages each names, the main ref's CLOSUREs say which re-checkpoint
//	         no ERASE followed, whose keys the next ERASE destroys, and each segment still listing a message takes
//	         its part. Nothing is kept on the device, so a restart, a wiped phone or another admin's device resumes
//	         the same way. Each ERASE names only the keys it destroys; one whose keys are gone already counts done
//	         (evs's NOTHING_TO_ERASE)
//	readers  on a hint every reader calls Refresh, which reads the erasure ref on and hands each newly erased message
//	         to MailLocalPurge, the hook the IMAP store, the search index and any cache of decrypted copies join, so
//	         no decrypted copy or cached key outlives the ERASE on a device that is running. A group member's device
//	         also drops its r/ reference (MailGroupRefs.Sync)
//	who      only a sidecar the authority says administers the repo erases: a consented, not read-only device of a
//	         mailbox's owner, or a group repo's admin. With no authority every call refuses
//
// A general repo whose signed RepoCreate marks it as a group or admin inbox uses a deletable slot per message
// (§15.7, QD-102). A retained version whose key is in a segment header has no slot to destroy and returns
// ErrMailNotShreddable.
//
// On every leg but the extension's. A MailEraser is safe for concurrent use: one erasure step runs at a time, among
// all of a device's erasers of one repo where they are over one EvsClient, so the ingest's, which its own ERASE's hint
// wakes, never spends the closure allowance on the parts the trash's is at.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

var (
	// This sidecar does not administer the repo, or no authority says it does.
	ErrMailNotEraser = errors.New("mail repo not administered by this sidecar")
	// A message with no m/ version and no deposit: nothing to erase under that month and id.
	ErrMailMessageAbsent = errors.New("mail message absent")
	// A version whose records name no slot, a general repo's: its keys cannot be destroyed by an ERASE of slot keys,
	// so nothing is claimed erased.
	ErrMailNotShreddable = errors.New("mail not shreddable by slot keys")
)

// Where one erasure stands, as SidecarErasure names its states.
const (
	MailErasureDone      = "done"
	MailErasureRewriting = "rewriting"
	MailErasureWaiting   = "waiting"
)

// What local state holds of erased mail. Implementations are safe for concurrent use.
type MailLocalPurge interface {
	// Deletes every decrypted copy and cached key of the messages on this device: the IMAP store's files, the search
	// index's rows, a list's cache. Called again for the same message after a restart, so it is idempotent.
	PurgeMail(ctx context.Context, repoId Id, messageIds []Id) error
}

// What erasure asks of §8's verified state. Implementations are safe for concurrent use.
type MailEraseAuthority interface {
	// Whether sidecarId administers repoId now (§8.8): it may erase there.
	Erases(repoId Id, sidecarId Id) bool
}

// MailEraseAuthority over the installed AclEngine: evs's admin right on the repo.
type MailEraseAclAuthority struct {
	Engine *AclEngine
	// Nil is real time.
	Clock Clock
}

// The admin right at the installed state.
func (self *MailEraseAclAuthority) Erases(repoId Id, sidecarId Id) bool {
	if self == nil || self.Engine == nil {
		return false
	}
	state := self.Engine.State()
	if state == nil {
		return false
	}
	access := state.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, clockOrReal(self.Clock).Now())
	return access.Rights.Has(AclEvsAdmin)
}

// What MailEraser is tuned by (MAIL-M7-16).
type MailEraseSettings struct {
	// How long a message stays in trash before ShredTrash erases it (§15.7: 30 days).
	TrashRetention time.Duration
	// The most this device's clock may be ahead of our server's for ShredTrash to erase by it: 10 min, as evs holds an
	// ERASE's own time (mail_erase_trash.go's clock row).
	TrashClockMaxAhead time.Duration
	// How many times one segment's part goes again after another writer's append moved the segment under it.
	// Non-positive tries once.
	SegmentRetryCount int
	// The closure bytes a day the estimate counts on while an erasure waits: §20.4's evs_closure_bytes_floor, 3
	// full segments, which no tightening goes under, so the estimate is §11.13's bound. Non-positive gives none.
	ClosureFloorByteCountPerDay int64
	// A format-2 mailbox's (mail_erase_index.go). The most bytes of one m/ file the eraser reads to count its chunk
	// documents: a message at pro.yml's highest mail_inbound_message_bytes with ingest's headers. A file past it is
	// listed to the bound this size gives. Non-positive reads none.
	MessageMaxByteCount int
	// The most a message's extracted text outgrows its bytes by, which bounds its chunk documents where they are not
	// counted: 4, past a single-byte charset's 3 UTF-8 bytes a byte. Non-positive takes 1.
	TextGrowthFactor int
	// The most documents one erasure's CUT lists: 256, about 6 KiB of the erasure set's 16,208 B, so pending erasures
	// share the set. An erasure of more refuses with ErrMailEraseBatchTooLarge before anything is destroyed.
	CutDocumentMaxCount int
	// The messages one trash shred's erasure takes in a format-2 mailbox, each batch one CUT: 64. Non-positive takes 1.
	ShredBatchMessageCount int
	// The same in a format-1 mailbox: 512, whose keys and note are well inside one push, and each message one read
	// before anything is destroyed, so an erasure cut off before its first ERASE loses little. Non-positive takes 1.
	ShredMessageMaxCount int
	// Between tries of a CUT a full erasure set made wait: 10 min, a reading, as the index's re-entry retry.
	CutRetryInterval time.Duration
	// The most bytes of one journaled erasure's file. Non-positive journals none.
	JournalMaxByteCount int64
	// The index's eraser's and extractor 1's; nil takes DefaultIndexEraseSettings and DefaultIndexFormatSettings.
	Index       *IndexEraseSettings
	IndexFormat *IndexFormatSettings
	// The store's; nil takes DefaultMailStoreSettings.
	Store *MailStoreSettings
}

// The one default.
func DefaultMailEraseSettings() *MailEraseSettings {
	return &MailEraseSettings{
		TrashRetention:              30 * 24 * time.Hour,
		TrashClockMaxAhead:          10 * time.Minute,
		SegmentRetryCount:           8,
		ClosureFloorByteCountPerDay: 3008 * 1024,
		MessageMaxByteCount:         int(DefaultMailIngestSettings().DepositMaxByteCount),
		TextGrowthFactor:            4,
		CutDocumentMaxCount:         256,
		ShredBatchMessageCount:      64,
		ShredMessageMaxCount:        512,
		CutRetryInterval:            10 * time.Minute,
		JournalMaxByteCount:         64 * 1024,
	}
}

// The repo's main ref and erasure ref as an eraser needs them. Implementations are safe for concurrent use.
type mailEraseStore interface {
	mailStore
	mailVersionStore
	// The holder's newest content of path and its push's time, no cache and no waiting change of this device, refusing
	// as Read refuses.
	ReadNewest(ctx context.Context, path string, maxByteCount int) ([]byte, time.Time, error)
	// path's content at its newest version whose push is dated by or earlier, refusing as Read refuses. A version dated
	// later than present, by a clock that ran ahead, is passed over. What dates a trash (mail_erase_trash.go).
	ReadPushedBy(ctx context.Context, path string, by time.Time, present time.Time, maxByteCount int) (*mailPushedContent, error)
	// One ERASE (evs_erase.go); one naming only keys gone already counts done.
	Erase(ctx context.Context, args *EvsEraseArgs) error
	// The committed ERASEs after afterVersion of the repo's erasure ref, oldest first, each with its note.
	Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)
	// One CLOSURE of the erasure (evs_closure.go): path written again as content, a whole checkpoint under a fresh
	// key, held to the version it stands at, its payload listing the replaced chain's keys. A
	// *MailStoreConflictError where the path stands at another version.
	Closure(ctx context.Context, erasureId Id, path string, content []byte, ifVersion uint64, erased []*EvsErasedKey) error
	// The committed CLOSUREs of the main ref, oldest first, each with its erasure's id and the keys it lists.
	Closures(ctx context.Context) ([]*EvsClosure, error)
}

// What ReadPushedBy found.
type mailPushedContent struct {
	// Whether a version stood by then, and its content.
	Stood   bool
	Content []byte
	// The search met more versions in a row dated later than present than it passes over, so a newer one may have stood.
	Cut bool
}

// What one call left of one erasure.
type MailErasure struct {
	ErasureId Id
	// The messages its ERASEs name.
	MessageIds []Id
	// MailErasureDone, MailErasureRewriting where a failure stopped it short, or MailErasureWaiting on a 429.
	State string
	// The i/ segments still listing a message of it, and their bytes: §11.13's wait row.
	SegmentsLeft int
	BytesLeft    int64
	// A format-2 mailbox's: whether the erasure's CUT stands, so its documents are masked and unpublishable; the
	// search index's rekey objects still to rewrite and their closure bytes, as the index's eraser counts them while
	// it waits; and whether its rewrite left a file unproven, so no ERASE said complete and the erasure stays
	// rewriting (mail_erase_index.go).
	Fenced           bool
	IndexObjectsLeft int64
	IndexBytesLeft   int64
	Unproven         bool
	// A format-2 mailbox's: whether it waits for room in the index's erasure set, which other erasures fill. NextTry is
	// then this device's own next try, no allowance's.
	SetFull bool
	// The last try that couldn't read the oldest versions of a message, a segment or an index file: a part is left that
	// evs doesn't show, and no ERASE says complete. Zero where this call read all of them.
	Unreached time.Time
	// When evs takes the next part, from the 429's retry_after_ms. Zero unless waiting.
	NextTry time.Time
	// §11.13's bound on its end at the allowance's floor. Zero unless waiting.
	Finish time.Time
}

// Whether the erasure, not done, holds up those after it: one that evs's allowance or another device's turn makes wait,
// since the next would meet the same. One left rewriting with no time to try again doesn't. A part that evs doesn't show
// (Unreached), an index file that doesn't read (Unproven) or a completion that evs doesn't take may never end, and each
// Resume tries it again. Nor does one that waits for room in the index's erasure set (SetFull): erasures that never end
// may fill the set for good, and the next one's bodies go without that room.
func (self *MailErasure) holdsUp() bool {
	return !self.SetFull && (self.State == MailErasureWaiting || self.State != MailErasureDone && !self.NextTry.IsZero())
}

// The erasure as §5.4's erasure event carries it.
func (self *MailErasure) Event() *SidecarErasure {
	return &SidecarErasure{
		ErasureId: self.ErasureId, State: self.State, ObjectsLeft: int64(self.SegmentsLeft) + self.IndexObjectsLeft,
		BytesLeft: self.BytesLeft + self.IndexBytesLeft, Unreached: self.Unreached, NextTry: self.NextTry, Finish: self.Finish,
	}
}

// What NewMailEraser builds on.
type MailEraserArgs struct {
	// The mailbox or the group repo.
	Repo *EvsRepo
	// This sidecar.
	SidecarId Id
	// Nil refuses every erasure.
	Authority MailEraseAuthority
	// Nil purges nothing: a device with no decrypted copies.
	Purge MailLocalPurge
	// Called with each erasure's standing as a call leaves it, on the caller's goroutine: §5.4's erasure event. In a
	// format-2 mailbox the index's eraser raises its own steps through it too, fenced among them.
	Progress func(erasure *SidecarErasure)
	// Where a format-2 mailbox's eraser journals an erasure between its CUT and its first ERASE: a directory of the
	// mail component's sealed store. Nil journals none, and a device killed there leaves a CUT no device finishes.
	Journal SidecarStore
	// Where ShredTrash keeps the dates it gave a trash itself (mail_trash_dates.go): that of a clock that ran ahead, and
	// every one in a storage of the network's own. The repo's own directory of the mail component's sealed store. Nil
	// keeps none, and such trash is never due.
	TrashDates SidecarStore
	// Nil is real time.
	Clock Clock
	// The time now by our server's clock, false where none is known: what ShredTrash judges Clock by. Nil knows none,
	// so ShredTrash refuses; no other erasure reads it.
	ServerTime func() (time.Time, bool)
	// Whether our servers hold the repo, whose clock then bounds every push's time, or a device of the network's own,
	// and false for known while this device has not heard which. Nil knows nothing, so ShredTrash refuses.
	HostedStorage func() (hosted bool, known bool)
	// Nil logs nothing.
	Log Logger
	// Nil takes DefaultMailEraseSettings.
	Settings *MailEraseSettings
}

// One mail repo's eraser on this device. See the file header.
type MailEraser struct {
	repoId    Id
	sidecarId Id
	store     mailEraseStore
	// The repo's deposit refs, for a deposit's slot; nil where the repo takes none.
	deposits  mailEraseDeposits
	erased    *mailErasedView
	authority MailEraseAuthority
	purge     MailLocalPurge
	progress  func(erasure *SidecarErasure)
	clock     Clock
	// See MailEraserArgs.
	serverTime func() (time.Time, bool)
	trashDates SidecarStore
	// who holds the repo (MailEraserArgs.HostedStorage)
	hostedStorage func() (hosted bool, known bool)
	log           Logger
	settings      *MailEraseSettings
	// A format-2 mailbox's index side (mail_erase_index.go): opened at its first use and kept, nil from indexOpen in
	// a format-1 mailbox, and a nil indexOpen where the eraser was built over no EvsRepo. Under eraseLock.
	indexOpen func(ctx context.Context) (*mailEraseIndex, error)
	index     *mailEraseIndex
	journal   *mailEraseJournal

	// Held over an erasure step, so one runs at a time: the repo's on this device (mailEraseLockOf), or the eraser's own
	// where it is built over no EvsRepo.
	eraseLock *sync.Mutex
}

// repo's erasure lock, one for as long as its EvsClient stands.
func mailEraseLockOf(repo *EvsRepo) *sync.Mutex {
	lock, _ := repo.client.mailEraseLocks.LoadOrStore(repo.repoId, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// The eraser of args.Repo.
func NewMailEraser(args *MailEraserArgs) (*MailEraser, error) {
	if args == nil || args.Repo == nil {
		return nil, fmt.Errorf("%w: no repo", ErrMailNotEraser)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailEraseSettings()
	}
	store := &mailEraseEvsStore{mailVaultEvsStore: &mailVaultEvsStore{mailEvsStore: newMailEvsStore(args.Repo, nil, settings.Store)}}
	eraser := newMailEraser(args.Repo.RepoId(), store, &mailIngestEvsRepo{repo: args.Repo}, args)
	repo := args.Repo
	eraser.eraseLock = mailEraseLockOf(repo)
	eraser.indexOpen = func(ctx context.Context) (*mailEraseIndex, error) {
		if !repo.client.Format2Admitted() {
			// a format-1 mailbox: no CUT, and no index to rewrite
			return nil, nil
		}
		return mailNewEraseIndex(ctx, repo, args, settings)
	}
	return eraser, nil
}

// An eraser of repoId over store's files and deposits' refs.
func newMailEraser(repoId Id, store mailEraseStore, deposits mailEraseDeposits, args *MailEraserArgs) *MailEraser {
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailEraseSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &MailEraser{
		repoId:        repoId,
		sidecarId:     args.SidecarId,
		store:         store,
		deposits:      deposits,
		erased:        newMailErasedView(),
		authority:     args.Authority,
		purge:         args.Purge,
		progress:      args.Progress,
		clock:         clockOrReal(args.Clock),
		serverTime:    args.ServerTime,
		trashDates:    args.TrashDates,
		hostedStorage: args.HostedStorage,
		log:           log,
		settings:      settings,
		journal:       &mailEraseJournal{store: args.Journal, maxByteCount: settings.JournalMaxByteCount},
		eraseLock:     &sync.Mutex{},
	}
}

// Reads the erasure ref on and purges this device's copies of each message a newly read ERASE names: what every
// reader does on a hint (the file header's readers row). The purge runs before Refresh returns; one that fails is
// returned, and the next Refresh of a restarted device purges again from the ref's start.
func (self *MailEraser) Refresh(ctx context.Context) ([]Id, error) {
	fresh, err := self.erased.refresh(ctx, self.store.Erasures)
	if err != nil {
		return nil, err
	}
	messageIds := []Id{}
	for _, erasure := range fresh {
		messages, _, ok := parseMailErasureNote(erasure.Note)
		if !ok || erasure.Completion {
			continue
		}
		for _, message := range messages {
			if !slices.Contains(messageIds, message.MessageId) {
				messageIds = append(messageIds, message.MessageId)
			}
		}
	}
	return messageIds, self.purgeLocal(ctx, messageIds)
}

// The mail that ERASEs name which nobody here can vouch for (evs_erase_judged.go), one row a device: it stays until the
// person says, and Erase is what erases it.
func (self *MailEraser) UncheckedErasures(ctx context.Context) ([]*MailUncheckedErasure, error) {
	if _, err := self.Refresh(ctx); err != nil {
		return nil, err
	}
	return self.erased.uncheckedErasures(ctx, self.store)
}

// The local purge of messageIds, where a hook stands.
func (self *MailEraser) purgeLocal(ctx context.Context, messageIds []Id) error {
	if self.purge == nil || len(messageIds) == 0 {
		return nil
	}
	return self.purge.PurgeMail(ctx, self.repoId, messageIds)
}

// Whether this sidecar may erase here.
func (self *MailEraser) allowed() bool {
	return self.authority != nil && self.authority.Erases(self.repoId, self.sidecarId)
}

// A walk of path's versions, ErrMailNotShreddable where one names no slot.
func (self *MailEraser) pathWalk(path string, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) *evsEraseWalk {
	return newMailEraseWalk(self.store, path, ErrMailNotShreddable, stretches)
}

// The deposits of the messages on every depositor's ref, each begun, none passed over. Every ref must answer before the
// first CUT or ERASE can commit.
func (self *MailEraser) depositWalks(ctx context.Context, messageIds []Id, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) (map[Id][]*evsEraseWalk, error) {
	walks := map[Id][]*evsEraseWalk{}
	if self.deposits == nil || len(messageIds) == 0 {
		return walks, nil
	}
	depositorIds, err := self.deposits.Depositors(ctx)
	if err != nil {
		return nil, err
	}
	for _, depositorId := range depositorIds {
		deposits, err := self.deposits.depositWalks(ctx, depositorId, messageIds, stretches)
		if err != nil {
			return nil, err
		}
		for _, deposit := range deposits {
			walks[deposit.messageId] = append(walks[deposit.messageId], deposit.walk)
		}
	}
	return walks, nil
}

// What a message's first ERASE takes, as its inventory found it.
type mailEraseInventory struct {
	keys []*EvsErasedKey
	// The m/ path's newest standing version, 0 where none stands.
	version uint64
	// An upper bound on the size of its deposits.
	depositByteCount uint64
	// Older versions' keys are left for the ERASEs after it.
	isShort bool
	// The m/ path's versions whose keys are all among keys, nil for a path of one page.
	stretch *evsErasedStretch
}

// The inventory of the message at path: the newest version's keys of each of its walks, and older ones' while they are
// fewer than keyCount. A walk that ends before that has shown the path whole.
func (self *MailEraser) inventory(ctx context.Context, path string, deposits []*evsEraseWalk, keyCount int) (*mailEraseInventory, error) {
	taken := &mailEraseInventory{}
	body := self.pathWalk(path, nil)
	for _, walk := range slices.Concat([]*evsEraseWalk{body}, deposits) {
		isNewest := true
		for {
			version, err := walk.next(ctx)
			if walk == body && errors.Is(err, ErrEvsPathAbsent) {
				break
			}
			if err != nil {
				return nil, err
			}
			if version == nil {
				break
			}
			fresh := []*EvsErasedKey{}
			for _, slotId := range version.SlotIds {
				if !slices.ContainsFunc(taken.keys, func(key *EvsErasedKey) bool { return key.SlotId == slotId }) {
					fresh = append(fresh, &EvsErasedKey{SlotId: slotId, KeyIndex: mailVaultSlotKeyIndex})
				}
			}
			if !isNewest && 0 < len(fresh) && keyCount < len(taken.keys)+len(fresh) {
				taken.isShort = true
				break
			}
			isNewest = isNewest && version.Removed
			taken.keys = append(taken.keys, fresh...)
			walk.cover(version, version)
			if walk != body {
				taken.depositByteCount = max(taken.depositByteCount, version.paddedSize)
			}
		}
	}
	taken.version, taken.stretch = body.standingVersion, body.stretch()
	return taken, nil
}

// Erases the messages of one month: see the file header. A message an ERASE named already is passed over, since
// Resume finishes its erasure; one with no version and no deposit refuses the call before anything is destroyed,
// as does one whose versions name no slot. The first ERASE destroys every message's body as it stands, or none. The result says
// where the erasure stands: done, or waiting with the time to call Resume, and an error after the first ERASE
// leaves the erasure for Resume. In a format-2 mailbox the erasure's CUT comes first, an erasure this device journaled
// and did not begin runs before this one, unless its month does not read (mailTrashMonthUnread), and an error once the
// CUT is sent leaves the erasure journaled for Resume.
func (self *MailEraser) Erase(ctx context.Context, month MailYearMonth, messageIds []Id) (*MailErasure, error) {
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	if !self.allowed() {
		return nil, ErrMailNotEraser
	}
	if _, err := self.Refresh(ctx); err != nil {
		return nil, err
	}
	index, err := self.indexOf(ctx)
	if err != nil {
		return nil, err
	}
	if index != nil {
		// an erasure a kill left between its CUT and its first ERASE takes its messages under its own id. One whose month
		// does not read stays journaled for Resume, which tells its error, and holds up no other
		if _, err := self.resumeJournaled(ctx, index); err != nil && !mailTrashMonthUnread(err) {
			return nil, err
		}
	}
	fresh := []Id{}
	for _, messageId := range messageIds {
		if _, erased := self.erased.erased(messageId); !erased && !slices.Contains(fresh, messageId) {
			fresh = append(fresh, messageId)
		}
	}
	if len(fresh) == 0 {
		return &MailErasure{MessageIds: fresh, State: MailErasureDone}, nil
	}
	return self.begin(ctx, NewId(), month, fresh, index)
}

// Begins the erasure of fresh, none of which an ERASE named, under erasureId: its CUT in a format-2 mailbox, its
// first ERASE, then its parts. Nil with an error where nothing was destroyed. Messages another admin's ERASE took
// first are left to that erasure, and one of no others ends here, done with none.
func (self *MailEraser) begin(ctx context.Context, erasureId Id, month MailYearMonth, fresh []Id, index *mailEraseIndex) (*MailErasure, error) {
	// CONSUME can destroy the inventoried deposit slot after ingest published the body.
	// A no-op ERASE made no durable promise. Re-inventory under the same erasure id.
	for attempt := 0; ; attempt++ {
		erasure, err := self.beginAttempt(ctx, erasureId, month, fresh, index)
		if !errors.Is(err, errMailEraseUncommitted) || attempt >= self.settings.SegmentRetryCount {
			return erasure, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := self.Refresh(ctx); err != nil {
			return nil, err
		}
		fresh = slices.DeleteFunc(slices.Clone(fresh), func(messageId Id) bool {
			_, erased := self.erased.erased(messageId)
			return erased
		})
		if len(fresh) == 0 {
			if index != nil {
				if err := self.journal.done(erasureId); err != nil {
					self.log.Warningf("[mail]erase %s: an erasure another admin's took first stays journaled: %v", self.repoId, err)
				}
			}
			return &MailErasure{MessageIds: []Id{}, State: MailErasureDone}, nil
		}
	}
}

// One inventory and first ERASE under the original erasure id.
func (self *MailEraser) beginAttempt(ctx context.Context, erasureId Id, month MailYearMonth, fresh []Id, index *mailEraseIndex) (*MailErasure, error) {
	erasure := &MailErasure{MessageIds: fresh, State: MailErasureDone}
	deposits, err := self.depositWalks(ctx, fresh, nil)
	if err != nil {
		return nil, err
	}
	portionKeyCount, _ := self.store.ErasePortion()
	// whether older versions' keys are left after the first ERASE
	short := false
	// the versions of the first message of a long history, which a restart passes over
	var stretch *evsErasedStretch
	keys := []*EvsErasedKey{}
	messages := []mailErasedMessage{}
	// whether any message's m/ file stands: only such a message can be in the search index
	standing := false
	documentCount := uint64(0)
	for _, messageId := range fresh {
		path := MailMessagePath(month, messageId)
		taken, err := self.inventory(ctx, path, deposits[messageId], portionKeyCount/len(fresh))
		if err != nil {
			return nil, err
		}
		standing = standing || 0 < taken.version
		short = short || taken.isShort
		stretch = cmp.Or(stretch, taken.stretch)
		if len(taken.keys) == 0 {
			return nil, ErrMailMessageAbsent
		}
		message := mailErasedMessage{Month: month, MessageId: messageId}
		if index != nil {
			message.Version, message.ChunkCount, err = self.documentOf(ctx, index, path, taken.version, taken.depositByteCount)
			if err != nil {
				return nil, err
			}
			documentCount += uint64(message.ChunkCount)
		}
		keys = append(keys, taken.keys...)
		messages = append(messages, message)
	}
	if index != nil && uint64(max(self.settings.CutDocumentMaxCount, 0)) < documentCount {
		return nil, ErrMailEraseBatchTooLarge
	}
	segments, err := self.segmentsListing(ctx, messages)
	if err != nil {
		return nil, err
	}
	erasure.ErasureId = erasureId
	if index != nil {
		if err := self.journal.begin(erasureId, month, fresh); err != nil {
			return nil, err
		}
		erasure.Fenced, err = self.cut(ctx, index, erasureId, messages)
		if err != nil {
			if mailEraseCutRefused(err) {
				// evs committed nothing of it: the erasure never began
				if doneErr := self.journal.done(erasureId); doneErr != nil {
					self.log.Warningf("[mail]erase %s: a refused erasure stays journaled: %v", self.repoId, doneErr)
				}
			}
			return nil, err
		}
	}
	// with no i/ row to re-key and no older version left, this ERASE ends a format-1 erasure, and a format-2 one of
	// messages no m/ file stands for, which the index never held; any other format-2 erasure ends with its index files'
	// rewrite
	complete := !short && len(segments) == 0 && (index == nil || !standing)
	testHookBarrier("mail.erase.message.before", "")
	note := mailErasureNote(messages, nil)
	err = self.store.Erase(ctx, &EvsEraseArgs{
		ErasureId: erasure.ErasureId, Keys: keys, Complete: complete, Note: note, stretch: stretch,
	})
	testHookBarrier("mail.erase.message.after", "")
	if err != nil {
		return nil, err
	}
	committed, err := self.readCommitted(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(committed.erasures, func(row *EvsErasure) bool {
		return !row.Completion && row.ErasureId == erasureId && bytes.Equal(row.Note, note)
	}) {
		return nil, errMailEraseUncommitted
	}
	if index != nil {
		if err := self.journal.done(erasureId); err != nil {
			// the next step finds its ERASE in evs's state and drops the entry
			self.log.Warningf("[mail]erase %s: a begun erasure stays journaled: %v", self.repoId, err)
		}
	}
	for _, message := range messages {
		self.erased.note(message.Month, message.MessageId, erasure.ErasureId)
	}
	if err := self.purgeLocal(ctx, fresh); err != nil {
		// the bodies are gone from evs; this device's copies go at its next Refresh or restart
		self.log.Warningf("[mail]erase %s: the local purge failed: %v", self.repoId, err)
	}
	late, err := self.eraseLate(ctx, erasureId, messages, committed, index, complete, short)
	if self.waits(erasure, err) {
		self.report(erasure)
		return erasure, nil
	}
	if err != nil {
		return erasure, err
	}
	if late.isComplete {
		self.report(erasure)
		return erasure, nil
	}
	if late.isUnreached {
		self.noteUnreached(erasure)
	}
	err = self.parts(ctx, erasure, late.messages, index, IndexResumeEraser, nil)
	self.report(erasure)
	return erasure, err
}

// Notes in erasure what a failure of its ERASEs means: true where evs only makes it wait.
func (self *MailEraser) waits(erasure *MailErasure, err error) bool {
	wait, refused := mailEraseRefusedForNow(err)
	switch {
	case refused:
		erasure.State = MailErasureWaiting
		erasure.NextTry = self.clock.Now().Add(wait)
	case err != nil:
		erasure.State = MailErasureRewriting
	}
	return refused
}

// Notes that this call couldn't read a path's oldest versions, so the erasure doesn't end with it.
func (self *MailEraser) noteUnreached(erasure *MailErasure) {
	erasure.State, erasure.Unreached = MailErasureRewriting, self.clock.Now()
}

// The CLOSUREs of the erasure whose replaced chain's keys aren't all among erasedKeys: no ERASE followed them.
func (self *MailEraser) orphansOf(ctx context.Context, erasureId Id, erasedKeys map[EvsErasedKey]bool) ([]*EvsClosure, error) {
	closures, err := self.store.Closures(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(closures), func(closure *EvsClosure) bool {
		return closure.ErasureId != erasureId || closure.Unchecked || !slices.ContainsFunc(closure.Keys, func(key *EvsErasedKey) bool { return !erasedKeys[*key] })
	}), nil
}

// An erasure's parts after its first ERASE: in a format-2 mailbox the search index's files first
// (mail_erase_index.go), then an ERASE for each orphaned CLOSURE a resume found, then the i/ segments' parts, the
// last ERASE of them completing the erasure where the index's rewrite left nothing unproven. With no i/ segment left
// to carry complete, the index's rewrite ends the erasure, by its last ERASE or a completion ERASE, or the last
// orphan's ERASE does; one evs's state still shows incomplete then takes a completion ERASE here (QD-1132), so no
// format-2 erasure reads done on this device alone. A format-1 one that evs's state shows incomplete once every part
// ran reads done on this device where nothing is left (settleFormat1). erasedKeys are the keys that evs's state shows
// destroyed as a resume runs it, nil in the call that began it. Fills erasure with where it stands.
func (self *MailEraser) parts(ctx context.Context, erasure *MailErasure, messages []mailErasedMessage, index *mailEraseIndex, role IndexResumeRole, erasedKeys map[EvsErasedKey]bool) error {
	segments, err := self.segmentsListing(ctx, messages)
	if err != nil {
		erasure.State = MailErasureRewriting
		return err
	}
	// A competing CLOSURE can make a row disappear. Read the main ref after the segments so that a CLOSURE
	// responsible for an already absent row is visible before deciding which ERASE can complete the operation.
	orphans, err := self.orphansOf(ctx, erasure.ErasureId, erasedKeys)
	if err != nil {
		erasure.State = MailErasureRewriting
		return err
	}
	mayComplete := erasure.Unreached.IsZero()
	// whether the index's rewrite was asked to end the erasure, a completion ERASE included
	indexEnds := false
	if index != nil && mailErasureDocumented(messages) {
		indexEnds = mayComplete && len(segments) == 0 && len(orphans) == 0
		ended, err := self.indexParts(ctx, index, erasure, messages, segments, role, indexEnds, erasedKeys != nil)
		if err != nil || ended {
			return err
		}
		mayComplete = mayComplete && !erasure.Unproven && !erasure.SetFull && erasure.Unreached.IsZero()
	}
	// a CLOSURE no ERASE followed: its replaced chain's keys still stand
	for index, closure := range orphans {
		testHookBarrier("mail.erase.orphan.before", "")
		err := self.store.Erase(ctx, &EvsEraseArgs{
			ErasureId: erasure.ErasureId, Keys: closure.Keys, Complete: mayComplete && len(segments) == 0 && index == len(orphans)-1,
		})
		testHookBarrier("mail.erase.orphan.after", "")
		if err != nil {
			erasure.State = MailErasureRewriting
			return err
		}
	}
	setRetryTime := erasure.NextTry
	err = self.rewrite(ctx, erasure, segments, messages, mayComplete)
	if erasure.SetFull && err == nil {
		if erasure.State == MailErasureWaiting {
			// the rows wait for evs's allowance, as the next erasure would
			erasure.SetFull = false
		} else {
			// its CUT is left
			erasure.State, erasure.NextTry = MailErasureWaiting, setRetryTime
		}
	}
	if err != nil || erasure.State != MailErasureDone {
		return err
	}
	// Even the last segment's ERASE may have found its keys already gone and committed nothing.
	if err := self.complete(ctx, erasure, index != nil && !indexEnds); err != nil || erasure.State == MailErasureDone || index != nil {
		return err
	}
	return self.settleFormat1(ctx, erasure, messages)
}

// Ends a format-1 erasure whose every part ran, though evs's state shows it incomplete: another step took its i/
// rows, or its last ERASE found its keys gone and committed nothing. A format-1 mailbox has no completion ERASE,
// since COMPLETION is format 2's flag (QD-1137), and an ERASE naming only keys already gone commits nothing, so evs
// would show the erasure rewriting for good. Read rewriting here too, it would end every Resume at itself, leaving
// the keys of a later erasure's orphaned CLOSURE standing, and would keep the ingest's reconcile walking it at each
// pass. So it reads done on this device once nothing is left, as format 1 read before QD-1132's completion ERASE and
// QD-1137's flag: its first ERASE and the rest's took every slot an inventory that every ref answered found (beginAttempt),
// no late body stands (eraseLate), each orphaned CLOSURE's keys went and every i/ segment listing a message was re-keyed
// (parts). The deposits' inventory is taken again first, as beginAttempt takes it, and a failure there reads nothing
// done: a slot of a deposit standing since the first ERASE goes by an ERASE that says complete, which evs then shows.
// Another device reads the erasure from evs's state and judges it so again.
func (self *MailEraser) settleFormat1(ctx context.Context, erasure *MailErasure, messages []mailErasedMessage) error {
	committed, err := self.readCommitted(ctx)
	if err != nil {
		erasure.State = MailErasureRewriting
		return err
	}
	walks, unreached, err := self.lateWalks(ctx, erasure.ErasureId, messages, committed, false, true)
	if err != nil {
		erasure.State = MailErasureRewriting
		return err
	}
	if 0 < len(walks) {
		isShort, err := self.eraseWalks(ctx, erasure.ErasureId, messages, walks, committed, !unreached)
		if self.waits(erasure, err) {
			return nil
		}
		if err != nil {
			return err
		}
		unreached = unreached || isShort
	}
	if unreached {
		self.noteUnreached(erasure)
		return nil
	}
	erasure.State = MailErasureDone
	return nil
}

// Ends an erasure whose every part ran with no i/ segment left to carry complete (QD-1132): done where an ERASE of it
// in evs's state says complete; else, where send says a format-2 mailbox's completion was not tried yet, by a
// completion ERASE (QD-1137) naming a key an earlier ERASE of it destroyed (evs_erase_completion.go), evs's state read
// back after it, its note naming nothing, since it destroys nothing. One that still reads incomplete stays rewriting,
// as when evs does not take the completion, and a refusal of the eraser's allowance waits.
func (self *MailEraser) complete(ctx context.Context, erasure *MailErasure, send bool) error {
	erasures, err := self.store.Erasures(ctx, 0)
	if err != nil {
		erasure.State = MailErasureRewriting
		return err
	}
	if mailErasureComplete(erasures, erasure.ErasureId) {
		erasure.State = MailErasureDone
		return nil
	}
	erasure.State = MailErasureRewriting
	if !send {
		return nil
	}
	key, ok := evsCompletionKeyOf(erasures, erasure.ErasureId, func(committed *EvsErasure) (Id, []*EvsErasedKey) {
		return committed.ErasureId, committed.Keys
	})
	if !ok {
		return nil
	}
	testHookBarrier("mail.erase.completion.before", "")
	err = self.store.Erase(ctx, &EvsEraseArgs{
		ErasureId: erasure.ErasureId, Keys: []*EvsErasedKey{key}, Complete: true, Note: mailErasureNote(nil, nil), Completion: true,
	})
	testHookBarrier("mail.erase.completion.after", "")
	if wait, refused := mailEraseRefusedForNow(err); refused {
		erasure.State = MailErasureWaiting
		erasure.NextTry = self.clock.Now().Add(wait)
		return nil
	}
	if err != nil {
		return err
	}
	if erasures, err = self.store.Erasures(ctx, 0); err != nil {
		return err
	}
	if mailErasureComplete(erasures, erasure.ErasureId) {
		erasure.State = MailErasureDone
	}
	return nil
}

// Whether an ERASE of erasureId among erasures says complete, as Resume reads an erasure done.
func mailErasureComplete(erasures []*EvsErasure, erasureId Id) bool {
	for _, erasure := range slices.Backward(evsErasuresJudged(erasures)) {
		if id, complete, applies := erasure.completionState(); id == erasureId && applies {
			return complete
		}
	}
	return false
}

// Finishes every erasure of the repo no ERASE completed: see the file header's resume row. Each erasure it took up is
// returned with where it stands; the first that waits or fails ends the call, since the next would meet the same
// allowance, but one left with no time to try again holds up none (MailErasure.holdsUp), and one that a segment of its
// own months or a file of it that does not read ends short is passed over, its error returned once the others are done
// (mailTrashMonthUnread). In a format-2 mailbox an erasure this device journaled and did not begin runs first, and an
// erasure another device began is taken up by the index's role rule (mail_erase_index.go), one not yet this device's left
// rewriting with the time it becomes so.
func (self *MailEraser) Resume(ctx context.Context) ([]*MailErasure, error) {
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	if !self.allowed() {
		return nil, ErrMailNotEraser
	}
	if _, err := self.Refresh(ctx); err != nil {
		return nil, err
	}
	index, err := self.indexOf(ctx)
	if err != nil {
		return nil, err
	}
	resumed := []*MailErasure{}
	// the errors of the erasures passed over
	var unread error
	if index != nil {
		journaled, err := self.resumeJournaled(ctx, index)
		resumed = append(resumed, journaled...)
		if err != nil && !mailTrashMonthUnread(err) || slices.ContainsFunc(journaled, (*MailErasure).holdsUp) {
			return resumed, err
		}
		unread = err
	}
	committed, err := self.readCommitted(ctx)
	if err != nil {
		return resumed, err
	}
	type standing struct {
		complete  bool
		late      bool
		unreached bool
		messages  []mailErasedMessage
		// the keys its ERASEs destroyed
		erasedKeys map[EvsErasedKey]bool
		// the device whose ERASE began it
		eraserId Id
	}
	byId := map[Id]*standing{}
	order := []Id{}
	// one that nobody here can vouch for is no reason to destroy a body (evs_erase_judged.go)
	for _, erasure := range evsErasuresJudged(committed.erasures) {
		_, complete, applies := erasure.completionState()
		if !applies {
			continue
		}
		state := byId[erasure.ErasureId]
		if state == nil {
			state = &standing{erasedKeys: map[EvsErasedKey]bool{}, eraserId: erasure.EraserSidecarId}
			byId[erasure.ErasureId] = state
			order = append(order, erasure.ErasureId)
		}
		state.complete = complete
		if erasure.Completion {
			continue
		}
		for _, key := range erasure.Keys {
			state.erasedKeys[*key] = true
		}
		if messages, _, ok := parseMailErasureNote(erasure.Note); ok {
			state.messages = mailMergeErasedMessages(state.messages, messages)
		}
	}
	began := slices.Clone(resumed)
	// A waiting index or segment rewrite does not hold back the destruction of
	// another erasure's late body. Check the bodies before spending closure quota.
	for _, erasureId := range order {
		state := byId[erasureId]
		if len(state.messages) == 0 || slices.ContainsFunc(began, func(erasure *MailErasure) bool { return erasure.ErasureId == erasureId }) {
			continue
		}
		erasure := &MailErasure{ErasureId: erasureId, MessageIds: mailErasedMessageIds(state.messages)}
		late, err := self.eraseLate(ctx, erasureId, state.messages, committed, index, state.complete, !state.complete)
		if self.waits(erasure, err) {
			self.report(erasure)
			return append(resumed, erasure), nil
		}
		if err != nil && !state.complete {
			// taken up, and not over
			erasure.State = MailErasureRewriting
			self.report(erasure)
			resumed = append(resumed, erasure)
		}
		if err != nil && mailTrashMonthUnread(err) {
			unread = errors.Join(unread, err)
			began = append(began, erasure)
			continue
		}
		if err != nil {
			return resumed, err
		}
		state.messages, state.complete, state.late, state.unreached = late.messages, late.isComplete, late.isLate, late.isUnreached
	}
	for _, erasureId := range order {
		state := byId[erasureId]
		if len(state.messages) == 0 || (state.complete && !state.late) ||
			slices.ContainsFunc(began, func(erasure *MailErasure) bool { return erasure.ErasureId == erasureId }) {
			continue
		}
		erasure := &MailErasure{ErasureId: erasureId, MessageIds: mailErasedMessageIds(state.messages), State: MailErasureRewriting}
		resumed = append(resumed, erasure)
		if state.complete {
			erasure.State = MailErasureDone
			self.report(erasure)
			continue
		}
		if state.unreached {
			self.noteUnreached(erasure)
		}
		err = self.parts(ctx, erasure, state.messages, index, self.resumeRole(state.eraserId), state.erasedKeys)
		self.report(erasure)
		if err != nil && mailTrashMonthUnread(err) {
			unread = errors.Join(unread, err)
			continue
		}
		if err != nil || erasure.holdsUp() {
			return resumed, err
		}
	}
	return resumed, unread
}

// The erasure's standing to the caller's sink.
func (self *MailEraser) report(erasure *MailErasure) {
	if self.progress != nil && erasure.ErasureId != (Id{}) {
		self.progress(erasure.Event())
	}
}

// Whether err is evs's 429, and the wait it names.
func mailEraseRefusedForNow(err error) (time.Duration, bool) {
	evsError, ok := EvsErrorOf(err)
	if !ok || evsError.Status != http.StatusTooManyRequests {
		return 0, false
	}
	return max(evsError.RetryAfter, 0), true
}

// §11.13's bound on a waiting erasure's end at the allowance's floor: the ⌈bytesLeft / floor⌉-th 00:00 UTC after the
// time it may try again. Zero where the floor gives no estimate.
func mailEraseFinish(nextTry time.Time, bytesLeft int64, floorByteCountPerDay int64) time.Time {
	if floorByteCountPerDay <= 0 || bytesLeft <= 0 {
		return time.Time{}
	}
	days := (bytesLeft + floorByteCountPerDay - 1) / floorByteCountPerDay
	midnight := nextTry.UTC().Truncate(24 * time.Hour)
	return midnight.Add(time.Duration(days) * 24 * time.Hour)
}
