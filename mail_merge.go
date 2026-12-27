//go:build !ios_extension && !sidecar_http

// The mail merge (§11.12's merge table's mail row, D-EVS-78, D-UI-6; FS-133's mail case; owner decision 816; question
// storage-plan-mail-merge-label; STORAGE-814 T59): a mailbox's or a group inbox's clash answered merge writes the
// union of both repos' messages and files into the destination's, each once, through this device, which reads
// the source and reads and writes the destination. The engine runs it after the source's cut-over
// (storage_migrate_merge.go), for a mailbox's kind and, by storageMigrateMergeKind, for a group inbox.
//
//	messages  every row of the source's i/, each month's segments in order and the first row of an id kept, as a
//	          list keeps it: one an erasure of either side names, or whose m/ no longer stands, is passed over; one
//	          whose m/ the destination holds already, by message id at its month's path, is skipped, as a rerun's
//	          are, and one this device's earlier deposit there still waits to bring; every other is deposited into the
//	          destination's repo on this device's own deposit ref, its plaintext the source's m/ as stored, ingest
//	          headers and all, and a MailDeposit whose merged field carries the source's row, and the destination's
//	          ingest writes it under that row's id and month, its labels kept and the row marked merged
//	          (mail_ingest.go's merged row). Ingest takes such a row only from a depositor that reads and writes the
//	          repo, so no deposit gains a label it could not write itself
//	flags     the source's f/ ops, seen, flagged, trash and every label, a sent copy's sent and a person's archive and
//	          verdicts among them, appended to the destination's f/ of the same month as they stand, each with its own
//	          clock and writer, so MAIL-FORMAT.md's order settles every key alike whatever side wrote it; one the
//	          destination's f/ holds already is not appended again (MailFlagWriter.Carry), and one naming a message
//	          either side erased stays behind. A member's flags on a group's messages ride its mailbox's f/ the same
//	          way. A month's flags go before its messages, so a cut leaves none in the inbox that the person trashed
//	trash     a trashed message's days start again, since the shred counts them from the push that brought the op
//	          (mail_erase_trash.go). A message the source erased and the destination holds goes to the destination's
//	          trash, by an op of the erasure's own time and eraser: a rerun writes the same op, which f/ holds already,
//	          and one put back since stays put back
//	files     the member's saved entries and its reverse-alias key (vault/), the sends that wait and what became of
//	          those of the last 30 days (or/ before o/, so no send goes twice), the reverse aliases (ra/), the choices
//	          about senders (bw/), forwarding, the spam model and the inbox preferences, each created in the destination
//	          where its path never stood: a path both hold keeps the destination's, and one removed or erased there
//	          stays so. One whose key an erasure destroyed is passed over, so it stays erased
//	left      a standing rule's record in bw/ and the approved recipients (rcpt/) stay with the source, since they let
//	          something be done unasked and the destination's settings count (decision 1347); so do p/, which each host
//	          measures anew, r/, which follows from the group's own reference sync, and Block Wizard's key and receipt
//	          in vault/, which name a repo of the source's network: the destination publishes its choices anew
//	behind    a message past DepositMaxByteCount, a file past its bound, a waiting send of a device the destination's
//	          log does not know or whose outcome stays behind, and mail the source had not filed yet when it was closed
//	          can't be carried, nor can a message, a file or a flag segment that is damaged or lost with no erasure
//	          naming it (storageMergeUnreadable), nor a message under m/ that no row of its month leads to, as a damaged
//	          index segment leaves it: they refuse the merge, or with LeaveBehind are named. What the destination holds
//	          already is none of them
//	judged    before anything is written every row is walked once and the merge refuses (ErrStorageMergeRefused,
//	          which reopens the clash without merge): a device that does not read the source or does not read and
//	          write the destination, past MessageMaxCount rows or VaultEntryMaxCount files, or anything behind where
//	          that refuses. A row that does not parse, or whose time is not its segment's month, is passed over as a
//	          list passes it over; one with no 16-byte id names no message. Damage shows only when a file is read, so a
//	          merge that leaves nothing out may refuse for it after its first writes
//	compare   with Compare nothing is written: the same walk counts what the destination, read at its holder, lacks. A
//	          message deposited and not yet ingested is missing until ingest has filed it
//	rerun     every write is a deposit ingest takes once by its m/ path, or create-only, so a rerun after a kill, or a
//	          run beside another, writes nothing twice: a message deposited twice is found standing by ingest, which
//	          only consumes the second
//	memory    one segment of at most 1 MiB, one month's ids and the listings of both sides' directories it met
//	          that month are held at once, for flags one source segment's ops with the SHA-256 of each op the
//	          destination's month holds, and each side's erased message ids; a message or a waiting send goes from the
//	          source's blob to the destination's write, never whole in memory (R-EVS-14, owner decision 815)
//
// Readings (notes): evs has no merge-only ref kind, the vault merge's same gap (record_evs.go), so the merge's
// deposits ride this device's own deposit ref, ingest holding a merged row to a depositor that reads and writes the
// repo at its push's pin; question storage-mail-merge-grace-merge-ref records it. Nothing here logs an address or a
// path (I-13); a result names what stays behind for the person's own page alone. On the desktop and mobile legs.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Registers the mail merge in the process's registry: a mailbox's, and a group inbox's by storageMigrateMergeKind.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_MAILBOX, storageMergeMail)
}

// What a mail merge can't carry, where the thing has no name of its own (StorageMergeResult.BehindNames). A page says
// it in its own words.
const (
	StorageMergeBehindUnfiledMail = "unfiled mail"
	StorageMergeBehindWaitingMail = "waiting mail"
	StorageMergeBehindSavedLogin  = "saved login"
	StorageMergeBehindMailFile    = "mail settings"
)

// The mail merge's limits (QD-702).
type MailMergeSettings struct {
	// 1,048,576: the most rows one merge carries, past which it refuses before it writes.
	MessageMaxCount int
	// 50 MiB + 64 KiB, ingest's DepositMaxByteCount: the most bytes of a carried message's deposit, its m/ and its
	// trailer, past which ingest would leave it standing unread, so the merge can't carry a row whose size passes it.
	DepositMaxByteCount int64
	// 64 KiB, ingest's TrailerMaxByteCount: the most bytes of a waiting deposit's trailer the merge reads.
	TrailerMaxByteCount int
	// 65,536: the most files beside the messages one merge carries, past which it refuses before it writes.
	VaultEntryMaxCount int
	// 64 KiB, the vault's EntryMaxByteCount: the most bytes of one saved file the merge reads.
	VaultEntryMaxByteCount int
	// The outbox's OutboxFileMaxByteCount and OutboxSignedMaxByteCount: a waiting send's bounds.
	OutboxFileMaxByteCount   int64
	OutboxSignedMaxByteCount int
	// 256 KiB, the largest of its writers' bounds: the most bytes of any other file the merge reads.
	FileMaxByteCount int
}

// The mail merge's defaults.
func DefaultMailMergeSettings() *MailMergeSettings {
	outbox := DefaultMailOutboxSettings()
	return &MailMergeSettings{
		MessageMaxCount:          1024 * 1024,
		DepositMaxByteCount:      50*1024*1024 + 64*1024,
		TrailerMaxByteCount:      64 * 1024,
		VaultEntryMaxCount:       64 * 1024,
		VaultEntryMaxByteCount:   64 * 1024,
		OutboxFileMaxByteCount:   int64(outbox.OutboxFileMaxByteCount),
		OutboxSignedMaxByteCount: outbox.OutboxSignedMaxByteCount,
		FileMaxByteCount:         256 * 1024,
	}
}

// The most bytes of the file at path a merge reads.
func (self *MailMergeSettings) maxByteCountOf(path string) int64 {
	switch family, _, _ := strings.Cut(path, "/"); family {
	case mailVaultFamily:
		return int64(self.VaultEntryMaxByteCount)
	case mailOutboxFamily:
		return self.OutboxFileMaxByteCount
	}
	return int64(self.FileMaxByteCount)
}

// What a mail merge reads of its source repo: its files and its erasure ref (mailEvsStore over the source's EvsRepo).
// Implementations are safe for concurrent use.
type MailMergeSource interface {
	// The newest content of path, refused with ErrMailStoreTooLarge past maxByteCount and ErrEvsPathAbsent where none
	// stands.
	Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error)
	// Read for a message, in a blob the caller closes.
	ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error)
	// The names of directory's children, ErrEvsPathAbsent where no directory stands.
	List(ctx context.Context, directory string) ([]string, error)
	// The committed ERASEs after afterVersion of the repo's erasure ref, oldest first.
	Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)
	// How many of the repo's deposits were never filed: mail that came in and that no ingest read before the source was
	// closed. It is in no index, so no merge finds it by its row. One that does not open counts too. isErased says of
	// each, and whether it opens, that an erasure took it: ingest would only consume it.
	UnfiledCount(ctx context.Context, isErased func(messageId Id, opens bool) bool) (int, error)
}

// What a mail merge writes into its destination repo through this device. Implementations are safe for concurrent
// use.
type MailMergeDestination interface {
	// The names of directory's children, ErrEvsPathAbsent where no directory stands.
	List(ctx context.Context, directory string) ([]string, error)
	// The committed ERASEs after afterVersion of the repo's erasure ref, oldest first.
	Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)
	// The ids of the messages that this device's merge deposited there and that ingest has not filed yet.
	DepositedIds(ctx context.Context) (map[Id]bool, error)
	// Deposits plaintext as this device's deposit into the repo (EvsRepo.Deposit), committed at the destination when it
	// answers: the source is freed next, so none may wait in a write queue.
	Deposit(ctx context.Context, plaintext BlobSource) error
	// Creates path holding content where it never stood, answering false where a file stands or stood there already.
	Create(ctx context.Context, path string, content BlobSource) (bool, error)
	// Whether path stands or ever stood there: one removed since stays removed.
	Stood(ctx context.Context, path string) (bool, error)
	// Appends flag op records to month's f/ as they stand, each one month's f/ holds already left out
	// (MailFlagWriter.Carry), answering how many it appended.
	AppendFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error)
	// How many of the records month's f/ does not hold.
	LackingFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error)
	// Whether the destination's log knows signerId as a device of the mailbox's owner, whose waiting send a prover
	// host there takes.
	SendsFor(signerId Id) bool
}

// What MailMerge is given.
type MailMergeArgs struct {
	Source      MailMergeSource
	Destination MailMergeDestination
	// StorageMergeArgs' own.
	Compare     bool
	LeaveBehind bool
	// Nil takes DefaultMailMergeSettings.
	Settings *MailMergeSettings
}

// One erased message of a merge's side: its month, and who erased it when.
type mailMergeErasure struct {
	month    MailYearMonth
	eraserId Id
	time     time.Time
}

// What the erasure ref of one side of a merge names: messages by id, and vault files by path.
type mailMergeErased struct {
	messageIdErasures map[Id]*mailMergeErasure
	paths             map[string]bool
	// The messages that only an erasure names which nobody there can vouch for: such a one stands while it opens.
	uncheckedIds map[Id]bool
}

// Reads one side's erasures. One that nobody there can vouch for erases nothing (evs_erase_judged.go).
func mailMergeReadErased(ctx context.Context, erasures func(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)) (*mailMergeErased, error) {
	read, err := erasures(ctx, 0)
	if err != nil {
		return nil, err
	}
	erased := &mailMergeErased{messageIdErasures: map[Id]*mailMergeErasure{}, paths: map[string]bool{}, uncheckedIds: map[Id]bool{}}
	for _, erasure := range read {
		if erasure.Unchecked {
			messages, _, _ := parseMailErasureNote(erasure.Note)
			for _, message := range messages {
				erased.uncheckedIds[message.MessageId] = true
			}
		}
		if erasure.Unchecked || erasure.Completion {
			continue
		}
		if messages, _, ok := parseMailErasureNote(erasure.Note); ok {
			for _, message := range messages {
				// an erasure in parts names its messages again: its first ERASE dates them, alike in every run
				if erased.messageIdErasures[message.MessageId] == nil {
					erased.messageIdErasures[message.MessageId] = &mailMergeErasure{
						month: message.Month, eraserId: erasure.EraserSidecarId, time: erasure.Time,
					}
				}
			}
			continue
		}
		for _, path := range mailVaultErasedPaths(erasure.Note) {
			erased.paths[path] = true
		}
	}
	return erased, nil
}

// Whether an erasure there took the message: one that nobody can vouch for takes only what doesn't open any more.
func (self *mailMergeErased) took(messageId Id, opens bool) bool {
	return self.messageIdErasures[messageId] != nil || !opens && self.uncheckedIds[messageId]
}

// The erased messages of month, in id order.
func (self *mailMergeErased) idsOf(month MailYearMonth) []Id {
	ids := []Id{}
	for id, erasure := range self.messageIdErasures {
		if erasure.month == month {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, mailIdCompare)
	return ids
}

// The destination's listings met so far, by directory: a month's go with it.
type mailMergeListings struct {
	destination    MailMergeDestination
	directoryNames map[string]map[string]bool
}

// Whether a file stands at path in the destination, as its directory was listed when it was first asked for.
func (self *mailMergeListings) holds(ctx context.Context, path string) (bool, error) {
	at := strings.LastIndex(path, "/")
	if at < 0 {
		return self.destination.Stood(ctx, path)
	}
	directory, name := path[:at], path[at+1:]
	names, ok := self.directoryNames[directory]
	if !ok {
		listed, err := self.destination.List(ctx, directory)
		if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
			return false, err
		}
		names = map[string]bool{}
		for _, listedName := range listed {
			names[listedName] = true
		}
		self.directoryNames[directory] = names
	}
	return names[name], nil
}

// One merge's run.
type mailMergeRun struct {
	args              *MailMergeArgs
	settings          *MailMergeSettings
	sourceErased      *mailMergeErased
	destinationErased *mailMergeErased
	// what an earlier run deposited and ingest has not filed yet
	depositedIds map[Id]bool
	// the outcomes in or/ that stay behind, by their name, whose sends stay with them
	behindOutcomeNames map[string]bool
	result             *StorageMergeResult
}

// The union of a mail repo's messages and files into another's: see the file header. The result counts the messages
// deposited and files created as Written and those the destination held already as Kept, and with Compare what it
// lacks as Missing.
func MailMerge(ctx context.Context, args *MailMergeArgs) (*StorageMergeResult, error) {
	if args == nil || args.Source == nil || args.Destination == nil {
		return nil, fmt.Errorf("%w: no source or destination", ErrStorageMergeRefused)
	}
	run := &mailMergeRun{args: args, settings: args.Settings, behindOutcomeNames: map[string]bool{}, result: &StorageMergeResult{}}
	if run.settings == nil {
		run.settings = DefaultMailMergeSettings()
	}
	var err error
	if run.sourceErased, err = mailMergeReadErased(ctx, args.Source.Erasures); err != nil {
		return nil, err
	}
	if run.destinationErased, err = mailMergeReadErased(ctx, args.Destination.Erasures); err != nil {
		return nil, err
	}
	months, err := run.months(ctx)
	if err != nil {
		return nil, err
	}
	paths, err := run.filePaths(ctx)
	if err != nil {
		return nil, err
	}
	if err := run.judge(ctx, months, paths); err != nil {
		return nil, err
	}
	if !args.Compare {
		if run.depositedIds, err = args.Destination.DepositedIds(ctx); err != nil {
			return nil, err
		}
	}
	for _, month := range months {
		listings := &mailMergeListings{destination: args.Destination, directoryNames: map[string]map[string]bool{}}
		if err := run.flags(ctx, month, listings); err != nil {
			return nil, err
		}
		if err := run.messages(ctx, month, listings); err != nil {
			return nil, err
		}
	}
	listings := &mailMergeListings{destination: args.Destination, directoryNames: map[string]map[string]bool{}}
	for _, path := range paths {
		if err := run.file(ctx, path, listings); err != nil {
			return nil, err
		}
	}
	return run.result, nil
}

// Names what the merge can't carry, or refuses the merge where its caller takes nothing left out.
func (self *mailMergeRun) behind(name string, why string) error {
	if !self.args.LeaveBehind {
		return fmt.Errorf("%w: %s", ErrStorageMergeRefused, why)
	}
	self.result.leaveBehind(name)
	return nil
}

// Whether either side erased the message.
func (self *mailMergeRun) erased(messageId Id) bool {
	return self.sourceErased.messageIdErasures[messageId] != nil || self.destinationErased.messageIdErasures[messageId] != nil
}

// Every row once before anything is written, so a merge that can't take the repo whole writes nothing (the file
// header's judged row).
func (self *mailMergeRun) judge(ctx context.Context, months []MailYearMonth, paths []string) error {
	rowCount := 0
	for _, month := range months {
		rowIds := map[Id]bool{}
		err := mailMergeRows(ctx, self.args.Source, month, func(entry *protocol.IndexEntry, id Id) error {
			rowCount += 1
			rowIds[id] = true
			if self.settings.MessageMaxCount < rowCount {
				return fmt.Errorf("%w: past %d messages", ErrStorageMergeRefused, self.settings.MessageMaxCount)
			}
			if !self.args.LeaveBehind && uint64(self.settings.DepositMaxByteCount) < entry.GetSize() {
				return fmt.Errorf("%w: a message past the deposit's bound", ErrStorageMergeRefused)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err := self.unlisted(ctx, month, rowIds); err != nil {
			return err
		}
	}
	unfiledCount, err := self.args.Source.UnfiledCount(ctx, self.sourceErased.took)
	if err != nil {
		return err
	}
	for range unfiledCount {
		if err := self.behind(StorageMergeBehindUnfiledMail, "mail that the source never filed"); err != nil {
			return err
		}
	}
	if self.args.LeaveBehind {
		return nil
	}
	for _, path := range paths {
		if !strings.HasPrefix(path, mailOutboxFamily+"/") {
			continue
		}
		content, _, err := self.args.Source.ReadBlob(ctx, path, self.settings.maxByteCountOf(path))
		if storageMergeGone(err) || storageMergeUnreadable(err) || errors.Is(err, ErrMailStoreTooLarge) {
			// the file's own turn says what becomes of it
			continue
		}
		if err != nil {
			return err
		}
		signerId, ok := mailMergeSendSigner(content, self.settings)
		content.Close()
		if ok && !self.args.Destination.SendsFor(signerId) {
			return fmt.Errorf("%w: a waiting send of a device the destination does not know", ErrStorageMergeRefused)
		}
	}
	return nil
}

// Leaves behind each of the source's messages of month under m/ that none of the month's rows leads to and the
// destination doesn't hold: no list shows it, so no row carries it, and without its name it would go with its store.
func (self *mailMergeRun) unlisted(ctx context.Context, month MailYearMonth, rowIds map[Id]bool) error {
	listings := &mailMergeListings{destination: self.args.Destination, directoryNames: map[string]map[string]bool{}}
	directory := mailMessageFamily + "/" + month.String()
	shards, err := self.args.Source.List(ctx, directory)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, shard := range shards {
		names, err := self.args.Source.List(ctx, directory+"/"+shard)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			path := directory + "/" + shard + "/" + name
			_, id, ok := ParseMailMessagePath(path)
			if !ok || rowIds[id] || self.erased(id) {
				continue
			}
			present, err := listings.holds(ctx, path)
			if err != nil {
				return err
			}
			if present {
				continue
			}
			if self.sourceErased.uncheckedIds[id] {
				// one that opens no more is gone, whoever erased it
				content, _, err := self.args.Source.ReadBlob(ctx, path, self.settings.DepositMaxByteCount)
				if err == nil {
					content.Close()
				}
				if mailBodyGone(err) {
					continue
				}
			}
			if err := self.behind(StorageMergeBehindUnfiledMail, "a message that no row of its month leads to"); err != nil {
				return err
			}
		}
	}
	return nil
}

// The months a merge goes through, oldest first: those of the source's rows, flags and messages, and those of the
// messages it erased.
func (self *mailMergeRun) months(ctx context.Context) ([]MailYearMonth, error) {
	months := []MailYearMonth{}
	for _, family := range []string{mailIndexFamily, mailFlagFamily, mailMessageFamily} {
		names, err := self.args.Source.List(ctx, family)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if month, ok := ParseMailYearMonth(name); ok {
				months = append(months, month)
			}
		}
	}
	for _, erasure := range self.sourceErased.messageIdErasures {
		months = append(months, erasure.month)
	}
	slices.Sort(months)
	return slices.Compact(months), nil
}

// Calls each with every row of month's i/ in segment order that names a message there, the first row of an id
// alone: one that does not parse, has no 16-byte id or a time outside month is passed over, as a list passes it
// over, and a segment past the readers' bound is closed and passed over, as the index build passes it, and so is one
// that can't be read: unlisted finds the messages that no row leads to for it.
func mailMergeRows(ctx context.Context, source MailMergeSource, month MailYearMonth, each func(entry *protocol.IndexEntry, id Id) error) error {
	names, err := source.List(ctx, MailIndexDirectory(month))
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	seen := map[Id]bool{}
	for _, n := range mailSegmentNumbers(names) {
		segment, _, err := source.Read(ctx, MailIndexPath(month, n), mailIndexSegmentReadMaxByteCount)
		if storageMergeGone(err) || storageMergeUnreadable(err) || errors.Is(err, ErrMailStoreTooLarge) {
			continue
		}
		if err != nil {
			return err
		}
		var eachErr error
		err = mailSegmentRecords(segment, func(index int, record []byte) error {
			entry := &protocol.IndexEntry{}
			if err := proto.Unmarshal(record, entry); err != nil {
				return nil
			}
			id, err := IdFromBytes(entry.GetId())
			if err != nil || entry.GetTime() == 0 || MailYearMonthOf(entry.GetTime()) != month || seen[id] {
				return nil
			}
			seen[id] = true
			eachErr = each(entry, id)
			return eachErr
		})
		if eachErr != nil {
			return eachErr
		}
		if errors.Is(err, ErrMailSegmentInvalid) {
			// a segment no reader walks past: what it held before the break was given
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The mailbox's sharded families a merge carries beside its messages, in the order it writes them: what became of a
// send before the send itself, so a prover host never meets the send alone and sends it again.
var mailMergeShardedFamilies = []string{
	mailVaultFamily, mailOutcomeFamily, mailOutboxFamily, mailReverseAliasFamily, mailBlockFamily,
}

// Its single files (MAIL-FORMAT.md's Paths).
var mailMergeSingleFiles = []string{MailForwardPath, MailSpamModelPath, MailInboxPreferencesPath}

// The source's files beside its messages, refused past VaultEntryMaxCount: see the file header's files and left rows.
func (self *mailMergeRun) filePaths(ctx context.Context) ([]string, error) {
	paths := []string{}
	for _, family := range mailMergeShardedFamilies {
		directories, err := self.args.Source.List(ctx, family)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, directory := range directories {
			names, err := self.args.Source.List(ctx, family+"/"+directory)
			if errors.Is(err, ErrEvsPathAbsent) {
				continue
			}
			if err != nil {
				return nil, err
			}
			for _, name := range names {
				if path := family + "/" + directory + "/" + name; path != mailBlockKeyPath() && path != mailBlockPublicationPath() && path != mailSpamChoicePath() {
					paths = append(paths, path)
				}
			}
			if self.settings.VaultEntryMaxCount < len(paths) {
				return nil, fmt.Errorf("%w: past %d saved files", ErrStorageMergeRefused, self.settings.VaultEntryMaxCount)
			}
		}
	}
	return append(paths, mailMergeSingleFiles...), nil
}

// One file beside the messages: see the file header's files, left and behind rows.
func (self *mailMergeRun) file(ctx context.Context, path string, listings *mailMergeListings) error {
	if self.sourceErased.paths[path] || self.destinationErased.paths[path] {
		return nil
	}
	if self.args.Compare {
		stood, err := listings.holds(ctx, path)
		if err == nil && !stood {
			stood, err = self.args.Destination.Stood(ctx, path)
		}
		if err != nil {
			return err
		}
		if stood {
			self.result.Kept += 1
			return nil
		}
	}
	family, name, _ := strings.Cut(path, "/")
	content, _, err := self.args.Source.ReadBlob(ctx, path, self.settings.maxByteCountOf(path))
	if storageMergeGone(err) {
		// gone since its listing, or erased: it stays so
		return nil
	}
	if errors.Is(err, ErrMailStoreTooLarge) {
		return self.fileBehind(ctx, path, "a file past its bound")
	}
	if storageMergeUnreadable(err) {
		return self.fileBehind(ctx, path, "a file that can't be read")
	}
	if err != nil {
		return err
	}
	defer content.Close()
	switch family {
	case mailBlockFamily:
		if isRule, err := mailMergeIsRule(content); err != nil || isRule {
			return err
		}
	case mailOutboxFamily:
		signerId, ok := mailMergeSendSigner(content, self.settings)
		if !ok {
			// no entry of its format, which no reader takes
			return nil
		}
		if !self.args.Destination.SendsFor(signerId) {
			return self.fileBehind(ctx, path, "a waiting send of a device the destination does not know")
		}
		if self.behindOutcomeNames[name] {
			// without what became of it a prover host there would send it again
			return self.fileBehind(ctx, path, "a waiting send whose outcome stays behind")
		}
	}
	if self.args.Compare {
		self.result.Missing += 1
		return nil
	}
	created, err := self.args.Destination.Create(ctx, path, content)
	if err != nil {
		return err
	}
	if created {
		self.result.Written += 1
	} else {
		self.result.Kept += 1
	}
	return nil
}

// Leaves one of the source's files behind by what it is to the person, or counts it kept where the destination has or
// had one at its path, which counts.
func (self *mailMergeRun) fileBehind(ctx context.Context, path string, why string) error {
	stood, err := self.args.Destination.Stood(ctx, path)
	if err != nil {
		return err
	}
	if stood {
		self.result.Kept += 1
		return nil
	}
	family, name, _ := strings.Cut(path, "/")
	switch family {
	case mailVaultFamily:
		return self.behind(StorageMergeBehindSavedLogin, why)
	case mailOutboxFamily:
		return self.behind(StorageMergeBehindWaitingMail, why)
	case mailOutcomeFamily:
		self.behindOutcomeNames[name] = true
	}
	return self.behind(StorageMergeBehindMailFile, why)
}

// Whether a bw/ record is a standing rule's own (mail_list_rule.go), which would act unasked in the destination.
func mailMergeIsRule(content BlobSource) (bool, error) {
	data, err := io.ReadAll(NewBlobReader(content))
	if err != nil {
		return false, err
	}
	record := &struct {
		Rule *json.RawMessage `json:"rule"`
	}{}
	return json.Unmarshal(data, record) == nil && record.Rule != nil, nil
}

// The signer that an o/ entry names, unverified (a prover host verifies it), false for a file that is no entry.
func mailMergeSendSigner(content BlobSource, settings *MailMergeSettings) (Id, bool) {
	length := [mailOutboxLengthByteCount]byte{}
	if read, _ := content.ReadAt(length[:], 0); read != len(length) {
		return Id{}, false
	}
	signedByteCount := int64(binary.BigEndian.Uint32(length[:]))
	if signedByteCount == 0 || int64(settings.OutboxSignedMaxByteCount) < signedByteCount || content.Size()-mailOutboxLengthByteCount < signedByteCount {
		return Id{}, false
	}
	data := make([]byte, signedByteCount)
	if read, _ := content.ReadAt(data, mailOutboxLengthByteCount); read != len(data) {
		return Id{}, false
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(data, signed) != nil {
		return Id{}, false
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	return signerId, err == nil
}

// One month's messages: see the file header's messages row.
func (self *mailMergeRun) messages(ctx context.Context, month MailYearMonth, listings *mailMergeListings) error {
	return mailMergeRows(ctx, self.args.Source, month, func(entry *protocol.IndexEntry, id Id) error {
		if self.erased(id) {
			return nil
		}
		path := MailMessagePath(month, id)
		present, err := listings.holds(ctx, path)
		if err != nil {
			return err
		}
		if present || self.depositedIds[id] {
			self.result.Kept += 1
			return nil
		}
		// a message past the bound has its subject for a name
		tooLarge := func() error {
			return self.behind(entry.GetSubject(), "a message past the deposit's bound")
		}
		message, _, err := self.args.Source.ReadBlob(ctx, path, self.settings.DepositMaxByteCount)
		if storageMergeGone(err) || self.sourceErased.uncheckedIds[id] && mailBodyGone(err) {
			// a row whose message is gone, an erasure's since the read: nothing to carry
			return nil
		}
		if storageMergeUnreadable(err) {
			return self.behind(entry.GetSubject(), "a message that can't be read")
		}
		if errors.Is(err, ErrMailStoreTooLarge) {
			return tooLarge()
		}
		if err != nil {
			return err
		}
		defer message.Close()
		tail, err := mailMergeTrailer(entry)
		if err != nil {
			return err
		}
		if self.settings.DepositMaxByteCount < message.Size()+int64(len(tail)) {
			return tooLarge()
		}
		if self.args.Compare {
			self.result.Missing += 1
			return nil
		}
		if err := self.args.Destination.Deposit(ctx, BlobConcat(message, bytes.NewReader(tail))); err != nil {
			return err
		}
		self.result.Written += 1
		return nil
	})
}

// One month's flags: the trash of what the source erased and the destination holds, then the source's f/ segment by
// segment as it stands (the file header's flags and trash rows).
func (self *mailMergeRun) flags(ctx context.Context, month MailYearMonth, listings *mailMergeListings) error {
	trashed := [][]byte{}
	for _, id := range self.sourceErased.idsOf(month) {
		if self.destinationErased.messageIdErasures[id] != nil {
			continue
		}
		present, err := listings.holds(ctx, MailMessagePath(month, id))
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		erasure := self.sourceErased.messageIdErasures[id]
		record, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.MailFlagOp{
			MessageId: id.Bytes(), Op: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true,
			Hlc: MailHlcTick(0, uint64(max(erasure.time.UnixMilli(), 0))), SidecarId: erasure.eraserId.Bytes(),
		})
		if err != nil {
			return err
		}
		trashed = append(trashed, record)
	}
	if err := self.carryFlags(ctx, month, trashed); err != nil {
		return err
	}
	names, err := self.args.Source.List(ctx, MailFlagDirectory(month))
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, n := range mailSegmentNumbers(names) {
		segment, _, err := self.args.Source.Read(ctx, MailFlagPath(month, n), mailFlagSegmentReadMaxByteCount)
		if storageMergeGone(err) || errors.Is(err, ErrMailStoreTooLarge) {
			continue
		}
		if storageMergeUnreadable(err) {
			if err := self.behind(StorageMergeBehindMailFile, "flags that can't be read"); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		records := [][]byte{}
		// a segment that does not parse gives what it holds before the break, as a reader takes it
		mailSegmentRecords(segment, func(index int, record []byte) error {
			op := &protocol.MailFlagOp{}
			if proto.Unmarshal(record, op) != nil {
				return nil
			}
			if id, err := IdFromBytes(op.GetMessageId()); err == nil && self.erased(id) {
				return nil
			}
			records = append(records, record)
			return nil
		})
		if err := self.carryFlags(ctx, month, records); err != nil {
			return err
		}
	}
	return nil
}

// Flag op records into the destination's f/ of month, or with Compare how many it lacks.
func (self *mailMergeRun) carryFlags(ctx context.Context, month MailYearMonth, records [][]byte) error {
	if len(records) == 0 {
		return nil
	}
	if self.args.Compare {
		lackingCount, err := self.args.Destination.LackingFlags(ctx, month, records)
		self.result.Missing += lackingCount
		return err
	}
	_, err := self.args.Destination.AppendFlags(ctx, month, records)
	return err
}

// A carried message's trailer and its length (MAIL-FORMAT.md's MailDeposit): the source's row in merged, and its
// address as the one recipient, none where it names none.
func mailMergeTrailer(entry *protocol.IndexEntry) ([]byte, error) {
	deposit := &protocol.MailDeposit{Version: mailFormatVersion, Merged: proto.CloneOf(entry)}
	// the row is the destination's to mark merged
	deposit.Merged.Merged = false
	if entry.GetAddress() != "" {
		deposit.Recipients = []string{entry.GetAddress()}
	}
	trailer, err := proto.MarshalOptions{Deterministic: true}.Marshal(deposit)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStorageMergeRefused, err)
	}
	return binary.BigEndian.AppendUint32(trailer, uint32(len(trailer))), nil
}

// Each standing deposit of depositorId in repo given to visit by its message's id, body nil for one that never opens,
// its key gone or its bytes damaged.
func mailMergeDeposits(ctx context.Context, repo mailIngestRepo, depositorId Id, visit func(messageId Id, body BlobSource) error) error {
	for afterVersion := uint64(0); ; {
		err := repo.ReadDeposits(ctx, depositorId, afterVersion, func(deposit *EvsDeposit, body BlobSource) error {
			return visit(Id(deposit.EntryId), body)
		})
		var openError *EvsDepositOpenError
		if !errors.As(err, &openError) || openError.Deposit == nil || openError.Deposit.Version <= afterVersion ||
			!storageMergeGone(openError.Err) && !storageMergeUnreadable(openError.Err) {
			return err
		}
		if err := visit(Id(openError.Deposit.EntryId), nil); err != nil {
			return err
		}
		afterVersion = openError.Deposit.Version
	}
}

// MailMergeSource over an EvsRepo: its files through mailEvsStore, its deposits as ingest reads them.
type mailMergeEvsSource struct {
	*mailEvsStore
	deposits mailIngestRepo
}

// See MailMergeSource.
func (self *mailMergeEvsSource) UnfiledCount(ctx context.Context, isErased func(messageId Id, opens bool) bool) (int, error) {
	depositorIds, err := self.deposits.Depositors(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, depositorId := range depositorIds {
		err := mailMergeDeposits(ctx, self.deposits, depositorId, func(messageId Id, body BlobSource) error {
			if !isErased(messageId, body != nil) {
				count += 1
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	return count, nil
}

// MailMergeDestination over an EvsRepo: its files through mailEvsStore, its deposits through EvsRepo.Deposit.
type mailMergeEvsDestination struct {
	repo          *EvsRepo
	store         *mailEvsStore
	settings      *MailStoreSettings
	mergeSettings *MailMergeSettings
	// this device, whose deposits the merge's are
	sidecarId Id
	// Reads the destination at its holder alone, never its cache or a waiting change: a comparing pass's.
	atHolder bool
	sendsFor func(signerId Id) bool
}

// The names under directory, through the destination's store.
func (self *mailMergeEvsDestination) List(ctx context.Context, directory string) ([]string, error) {
	if self.atHolder {
		return self.store.listAtHolder(ctx, directory)
	}
	return self.store.List(ctx, directory)
}

// See MailMergeDestination.
func (self *mailMergeEvsDestination) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	return self.store.Erasures(ctx, afterVersion)
}

// See MailMergeDestination: the row in the trailer of each of this device's standing deposits.
func (self *mailMergeEvsDestination) DepositedIds(ctx context.Context) (map[Id]bool, error) {
	depositedIds := map[Id]bool{}
	err := mailMergeDeposits(ctx, &mailIngestEvsRepo{repo: self.repo}, self.sidecarId, func(messageId Id, body BlobSource) error {
		if body == nil {
			return nil
		}
		_, deposit, err := mailOpenDeposit(body, self.mergeSettings.DepositMaxByteCount, self.mergeSettings.TrailerMaxByteCount)
		if err != nil {
			// no deposit of a merge's
			return nil
		}
		if id, err := IdFromBytes(deposit.GetMerged().GetId()); err == nil {
			depositedIds[id] = true
		}
		return nil
	})
	return depositedIds, err
}

// This device's deposit of plaintext into the destination's repo.
func (self *mailMergeEvsDestination) Deposit(ctx context.Context, plaintext BlobSource) error {
	reader := NewBlobReader(plaintext)
	defer reader.Close()
	_, err := self.repo.Deposit(ctx, &EvsDepositArgs{Body: reader, Size: plaintext.Size(), Committed: true})
	return err
}

// path created holding content where nothing ever stood, by a path CAS on no version, no removal's either.
func (self *mailMergeEvsDestination) Create(ctx context.Context, path string, content BlobSource) (bool, error) {
	write := &mailStoreWrite{Path: path, Source: content, CreateOnce: true}
	if path == MailSpamModelPath {
		write.Reserved = EvsReservedMailModel
	}
	_, err := self.store.Write(ctx, []*mailStoreWrite{write})
	if mailStoreConflictOn(err, path) || errors.Is(err, ErrEvsPathMoved) {
		return false, nil
	}
	return err == nil, err
}

// See MailMergeDestination: whether the path has a version, a removal among them.
func (self *mailMergeEvsDestination) Stood(ctx context.Context, path string) (bool, error) {
	return storageMergeStood(ctx, self.repo, self.store.refName, path)
}

// Op records appended to month's f/ by a writer that keeps each as it stands.
func (self *mailMergeEvsDestination) AppendFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	return self.flagWriter(self.store).Carry(ctx, month, records)
}

// See MailMergeDestination, read at the holder.
func (self *mailMergeEvsDestination) LackingFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	return self.flagWriter(&mailStoreListedAtHolder{mailStore: self.store}).lacking(ctx, month, records)
}

// A writer of f/ through store as this device.
func (self *mailMergeEvsDestination) flagWriter(store mailStore) *MailFlagWriter {
	return NewMailFlagWriter(store, NewMailHlc(self.repo.Client().clock), self.sidecarId, self.settings)
}

// How many of records month's f/ does not hold as they stand: what Carry would append.
func (self *MailFlagWriter) lacking(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	held, err := self.heldRecords(ctx, month)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, record := range records {
		if key := sha256.Sum256(record); !held[key] {
			held[key] = true
			count += 1
		}
	}
	return count, nil
}

// See MailMergeDestination.
func (self *mailMergeEvsDestination) SendsFor(signerId Id) bool {
	return self.sendsFor(signerId)
}

// The verified access state and this device's identity through client, ErrStorageMergeRefused where none answers.
func storageMergeAcl(client *EvsClient) (*AclState, *SidecarIdentity, error) {
	view, err := client.verifier.config()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: no verified state: %v", ErrStorageMergeRefused, err)
	}
	holder, ok := view.(interface{ Acl() (*AclState, error) })
	if !ok || client.args.Identity == nil {
		return nil, nil, fmt.Errorf("%w: no verified state", ErrStorageMergeRefused)
	}
	acl, err := holder.Acl()
	if err != nil || acl == nil {
		return nil, nil, fmt.Errorf("%w: no verified state", ErrStorageMergeRefused)
	}
	identity := client.args.Identity()
	if identity == nil {
		return nil, nil, fmt.Errorf("%w: no identity", ErrStorageMergeRefused)
	}
	return acl, identity, nil
}

// The rights this device's own verified state gives it on repoId through client: ErrStorageMergeRefused where they
// do not hold required, or no verified state or identity answers.
func storageMergeMailRights(client *EvsClient, repoId Id, required AclEvsRights) error {
	acl, identity, err := storageMergeAcl(client)
	if err != nil {
		return err
	}
	access := acl.EvsAccess(AclSidecarSubject(identity.SidecarId), repoId, AclTokenAudienceEvs, client.clock.Now())
	if !access.Rights.Has(required) {
		return fmt.Errorf("%w: this device's rights on %s", ErrStorageMergeRefused, repoId)
	}
	return nil
}

// The engine's mail merge over the two stores' EvsRepos (see the file header), for a mailbox's or a group inbox's
// clash: a diverged repo of the same id takes the union too, since a replay would sign other devices' messages as
// this device's.
func storageMergeMail(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	if args.Source == nil || args.Destination == nil {
		return nil, fmt.Errorf("%w: no source or destination", ErrStorageMergeRefused)
	}
	if err := storageMergeMailRights(args.Source.Client(), args.Source.RepoId(), AclEvsRead); err != nil {
		return nil, err
	}
	if err := storageMergeMailRights(args.Destination.Client(), args.Destination.RepoId(), AclEvsRead|AclEvsWrite); err != nil {
		return nil, err
	}
	acl, identity, err := storageMergeAcl(args.Destination.Client())
	if err != nil {
		return nil, err
	}
	settings := DefaultMailMergeSettings()
	if args.Settings != nil && args.Settings.Mail != nil {
		settings = args.Settings.Mail
	}
	storeSettings := DefaultMailStoreSettings()
	source := newMailEvsStore(args.Source, nil, storeSettings)
	source.vaultReader = mailVaultReaderMerge
	ownerMemberId, _ := IdFromBytes(acl.Repo(args.Destination.RepoId()).GetOwnerMemberId())
	return MailMerge(ctx, &MailMergeArgs{
		Source: &mailMergeEvsSource{mailEvsStore: source, deposits: &mailIngestEvsRepo{repo: args.Source}},
		Destination: &mailMergeEvsDestination{
			repo: args.Destination, store: newMailEvsStore(args.Destination, nil, storeSettings), settings: storeSettings,
			mergeSettings: settings, sidecarId: identity.SidecarId, atHolder: args.Compare,
			sendsFor: func(signerId Id) bool { return acl.ConsentedFor(signerId, ownerMemberId) },
		},
		Compare:     args.Compare,
		LeaveBehind: args.LeaveBehind,
		Settings:    settings,
	})
}

// Whether err says what stood at a source's path is gone: nothing to carry. A path whose key an ERASE destroyed can
// stand, its remover having stopped between the ERASE and the path's removal.
func mailMergeGone(err error) bool {
	return errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsErased) || errors.Is(err, ErrEvsSealInvalid) ||
		errors.Is(err, ErrEvsObjectMissing)
}
