//go:build !ios_extension && !sidecar_http

// The mail merge (§11.12's merge table's mail row, D-EVS-78, D-UI-6; FS-133's mail case; owner decision 816; question
// storage-plan-mail-merge-label; STORAGE-814 T59): a mailbox's or a group inbox's clash answered merge writes the
// union of both repos' messages and saved entries into the destination's, each once, through this device, which reads
// the source and reads and writes the destination. The engine runs it after the source's cut-over
// (storage_migrate_merge.go), for a mailbox's kind and, by storageMigrateMergeKind, for a group inbox.
//
//	messages  every row of the source's i/, each month's segments in order and the first row of an id kept, as a
//	          list keeps it: one an erasure of the source's names, or whose m/ no longer stands, is passed over; one
//	          whose m/ the destination holds already, by message id at its month's path, is skipped, as a rerun's
//	          are; every other is deposited into the destination's repo on this device's own deposit ref, its
//	          plaintext the source's m/ as stored, ingest headers and all, and a MailDeposit whose merged field
//	          carries the source's row, and the destination's ingest writes it under that row's id and month, its
//	          labels kept and the row marked merged (mail_ingest.go's merged row). Ingest takes such a row only from a
//	          depositor that reads and writes the repo, so no deposit gains a label it could not write itself
//	flags     the source's f/ ops, seen, flagged, trash and every label, a sent copy's sent and a person's archive and
//	          verdicts among them, appended to the destination's f/ of the same month as they stand, each with its own
//	          clock and writer, so MAIL-FORMAT.md's order settles every key alike whatever side wrote it; one the
//	          destination's f/ holds already is not appended again (MailFlagWriter.Carry), and one naming a message the
//	          source erased stays behind. A member's flags on a group's messages ride its mailbox's f/ the same way
//	saved     the source's vault/ files, the member's saved entries and its reverse-alias key, each created in the
//	          destination where its path stands absent, a path both hold keeping the destination's (MAIL-FORMAT.md's
//	          create-only key); one that does not read, an entry the source erased, is passed over, so it stays erased
//	records   what else the member's mailbox holds that no device makes again: each send's outcomes (or/), the
//	          verified forwarding address and its reverse aliases (forward, ra/), the approved recipients (rcpt/) and
//	          the inbox preferences (s/inboxes), each created where its path stands absent, the destination's kept
//	          where both hold one. s/model and p/ stay behind: the destination learns and measures its own
//	waiting   the mail still to be sent: each o/ entry as its device signed it, after every or/ record, so a domain that
//	          has it is not sent to again. An entry is created only where the destination never held its effect key,
//	          so a rerun after one of the member's hosts sent it and removed it creates none
//	judged    before anything is written every row is walked once and the merge refuses (ErrStorageMergeRefused,
//	          which reopens the clash without merge): a device that does not read the source or does not read and
//	          write the destination, past MessageMaxCount rows, VaultEntryMaxCount saved files or RecordMaxCount
//	          records and waiting entries, or a row past DepositMaxByteCount. A row that does not parse, or whose time
//	          is not its segment's month, is passed over as a list passes it over; one with no 16-byte id names no
//	          message
//	rerun     every write is a deposit ingest takes once by its m/ path, or create-only, so a rerun after a kill
//	          writes only what the last run had not: a message deposited and not yet ingested is deposited again, and
//	          ingest finds the first one's m/ standing and only consumes the second. What the last run created and
//	          the destination's people removed since is not created again (storageMergeLanded)
//	memory    one segment of at most 1 MiB, one month's ids and the listings of the destination's m/ directories it
//	          met that month are held at once, and for flags one source segment's ops with the SHA-256 of each op the
//	          destination's month holds; a message goes from the source's blob to the deposit's, never whole in memory
//	          (R-EVS-14, owner decision 815)
//
// Readings (notes): evs has no merge-only ref kind, the vault merge's same gap (record_evs.go), so the merge's deposits
// ride this device's own deposit ref, ingest holding a merged row to a depositor that reads and writes the repo at its
// push's pin; question storage-mail-merge-grace-merge-ref records it. Incomplete: r/'s group references are not
// carried, a group message's references following from the group's own reference sync. On the desktop and mobile
// legs.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the mail merge in the process's registry: a mailbox's, and a group inbox's by storageMigrateMergeKind.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_MAILBOX, storageMergeMail)
}

// The mail merge's limits (QD-702).
type MailMergeSettings struct {
	// 1,048,576: the most rows one merge carries, past which it refuses before it writes.
	MessageMaxCount int
	// 50 MiB + 64 KiB, ingest's DepositMaxByteCount: the most bytes of a carried message's deposit, its m/ and its
	// trailer, past which ingest would leave it standing unread, so the merge refuses a row whose size passes it.
	DepositMaxByteCount int64
	// 65,536: the most saved files (vault/) one merge carries, past which it refuses before it writes.
	VaultEntryMaxCount int
	// 64 KiB, the vault's EntryMaxByteCount: the most bytes of one saved file the merge reads.
	VaultEntryMaxByteCount int
	// 262,144: the most records and waiting entries (or/, ra/, rcpt/, o/) one merge carries, past which it refuses
	// before it writes.
	RecordMaxCount int
	// 64 KiB, the mailbox's own bound of each: the most bytes of one record the merge reads. No device reads one past
	// it, so it stays behind.
	RecordMaxByteCount int
	// 50 MiB + 64 KiB and its length, the outbox's OutboxFileMaxByteCount: the most bytes of one waiting entry. No host
	// sends one past it, so it stays behind.
	OutboxMaxByteCount int64
}

// The mail merge's defaults.
func DefaultMailMergeSettings() *MailMergeSettings {
	return &MailMergeSettings{
		MessageMaxCount:        1024 * 1024,
		DepositMaxByteCount:    50*1024*1024 + 64*1024,
		VaultEntryMaxCount:     64 * 1024,
		VaultEntryMaxByteCount: 64 * 1024,
		RecordMaxCount:         256 * 1024,
		RecordMaxByteCount:     64 * 1024,
		OutboxMaxByteCount:     int64(DefaultMailOutboxSettings().OutboxFileMaxByteCount),
	}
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
}

// What a mail merge writes into its destination repo through this device. Implementations are safe for concurrent
// use.
type MailMergeDestination interface {
	// The names of directory's children, ErrEvsPathAbsent where no directory stands.
	List(ctx context.Context, directory string) ([]string, error)
	// Deposits plaintext as this device's deposit into the repo (EvsRepo.Deposit), committed at the destination when it
	// answers: the source is freed next, so none may wait in a write queue.
	Deposit(ctx context.Context, plaintext BlobSource) error
	// Creates path holding content where it stands absent, answering false where a file stood there already.
	Create(ctx context.Context, path string, content []byte) (bool, error)
	// Creates path holding content, read at its offsets, where nothing ever stood there, answering false where a file
	// stands or one that stood was removed.
	CreateOnce(ctx context.Context, path string, content BlobSource) (bool, error)
	// Appends flag op records to month's f/ as they stand, each one month's f/ holds already left out
	// (MailFlagWriter.Carry), answering how many it appended.
	AppendFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error)
}

// What MailMerge is given.
type MailMergeArgs struct {
	Source      MailMergeSource
	Destination MailMergeDestination
	// Nil takes DefaultMailMergeSettings.
	Settings *MailMergeSettings
}

// The union of a mail repo's messages, saved entries, records and waiting mail into another's: see the file header. The
// result counts the messages deposited and the files created as Written and those the destination held already as Kept.
func MailMerge(ctx context.Context, args *MailMergeArgs) (*StorageMergeResult, error) {
	if args == nil || args.Source == nil || args.Destination == nil {
		return nil, fmt.Errorf("%w: no source or destination", ErrStorageMergeRefused)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailMergeSettings()
	}
	erased := newMailErasedView()
	if _, err := erased.refresh(ctx, args.Source.Erasures); err != nil {
		return nil, err
	}
	months, err := mailMergeMonths(ctx, args.Source)
	if err != nil {
		return nil, err
	}
	// judged first: every row once, so a merge that cannot take the repo whole writes nothing
	rowCount := 0
	for _, month := range months {
		err := mailMergeRows(ctx, args.Source, month, func(entry *protocol.IndexEntry, id Id) error {
			rowCount += 1
			if settings.MessageMaxCount < rowCount {
				return fmt.Errorf("%w: past %d messages", ErrStorageMergeRefused, settings.MessageMaxCount)
			}
			if uint64(settings.DepositMaxByteCount) < entry.GetSize() {
				return fmt.Errorf("%w: a message past the deposit's bound", ErrStorageMergeRefused)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	savedPaths, err := mailMergeSavedPaths(ctx, args.Source, settings.VaultEntryMaxCount)
	if err != nil {
		return nil, err
	}
	recordCount := 0
	for _, family := range append(slices.Clone(mailMergeRecordFamilies), mailOutboxFamily) {
		err := mailMergeFamily(ctx, args.Source, family, func(path string) error {
			recordCount += 1
			if settings.RecordMaxCount < recordCount {
				return fmt.Errorf("%w: past %d records", ErrStorageMergeRefused, settings.RecordMaxCount)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	result := &StorageMergeResult{}
	for _, month := range months {
		if err := mailMergeMonth(ctx, args, settings, erased, month, result); err != nil {
			return nil, err
		}
	}
	if err := mailMergeFlags(ctx, args, erased); err != nil {
		return nil, err
	}
	for _, path := range savedPaths {
		content, _, err := args.Source.Read(ctx, path, settings.VaultEntryMaxByteCount)
		if mailMergeGone(err) {
			// gone since its listing, or erased: it stays so
			continue
		}
		if errors.Is(err, ErrMailStoreTooLarge) {
			return nil, fmt.Errorf("%w: a saved file past its bound", ErrStorageMergeRefused)
		}
		if err != nil {
			return nil, err
		}
		created, err := args.Destination.Create(ctx, path, content)
		if err != nil {
			return nil, err
		}
		if created {
			result.Written += 1
		} else {
			result.Kept += 1
		}
	}
	if err := mailMergeRecords(ctx, args, settings, result); err != nil {
		return nil, err
	}
	if err := mailMergeWaiting(ctx, args, settings, result); err != nil {
		return nil, err
	}
	return result, nil
}

// The families and the single files the file header's records row carries.
var (
	mailMergeRecordFamilies = []string{mailOutcomeFamily, mailReverseAliasFamily, mailRecipientApprovalFamily}
	mailMergeRecordFiles    = []string{MailForwardPath, MailInboxPreferencesPath}
)

// Whether err says what stood at a source's path is gone: nothing to carry. A path whose key an ERASE destroyed can
// stand, its remover having stopped between the ERASE and the path's removal.
func mailMergeGone(err error) bool {
	return errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsErased) || errors.Is(err, ErrEvsSealInvalid) ||
		errors.Is(err, ErrEvsObjectMissing)
}

// The file header's records row.
func mailMergeRecords(ctx context.Context, args *MailMergeArgs, settings *MailMergeSettings, result *StorageMergeResult) error {
	carry := func(path string) error {
		content, _, err := args.Source.Read(ctx, path, settings.RecordMaxByteCount)
		if mailMergeGone(err) || errors.Is(err, ErrMailStoreTooLarge) {
			return nil
		}
		if err != nil {
			return err
		}
		created, err := args.Destination.Create(ctx, path, content)
		if err != nil {
			return err
		}
		if created {
			result.Written += 1
		} else {
			result.Kept += 1
		}
		return nil
	}
	for _, path := range mailMergeRecordFiles {
		if err := carry(path); err != nil {
			return err
		}
	}
	for _, family := range mailMergeRecordFamilies {
		if err := mailMergeFamily(ctx, args.Source, family, carry); err != nil {
			return err
		}
	}
	return nil
}

// The file header's waiting row.
func mailMergeWaiting(ctx context.Context, args *MailMergeArgs, settings *MailMergeSettings, result *StorageMergeResult) error {
	return mailMergeFamily(ctx, args.Source, mailOutboxFamily, func(path string) error {
		entry, _, err := args.Source.ReadBlob(ctx, path, settings.OutboxMaxByteCount)
		if mailMergeGone(err) || errors.Is(err, ErrMailStoreTooLarge) {
			return nil
		}
		if err != nil {
			return err
		}
		defer entry.Close()
		created, err := args.Destination.CreateOnce(ctx, path, entry)
		if err != nil {
			return err
		}
		if created {
			result.Written += 1
		} else {
			result.Kept += 1
		}
		return nil
	})
}

// Calls each with the path of every file of one of the source's sharded families, <family>/<h>/<name>, one directory's
// names held at a time.
func mailMergeFamily(ctx context.Context, source MailMergeSource, family string, each func(path string) error) error {
	directories, err := source.List(ctx, family)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, directory := range directories {
		names, err := source.List(ctx, family+"/"+directory)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := each(family + "/" + directory + "/" + name); err != nil {
				return err
			}
		}
	}
	return nil
}

// The source's months with i/ segments, oldest first.
func mailMergeMonths(ctx context.Context, source MailMergeSource) ([]MailYearMonth, error) {
	names, err := source.List(ctx, mailIndexFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	months := []MailYearMonth{}
	for _, name := range names {
		if month, ok := ParseMailYearMonth(name); ok {
			months = append(months, month)
		}
	}
	slices.Sort(months)
	return slices.Compact(months), nil
}

// Calls each with every row of month's i/ in segment order that names a message there, the first row of an id
// alone: one that does not parse, has no 16-byte id or a time outside month is passed over, as a list passes it
// over, and a segment past the readers' bound is closed and passed over, as the index build passes it.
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
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrMailStoreTooLarge) {
			continue
		}
		if err != nil {
			return err
		}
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
			return each(entry, id)
		})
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

// The source's saved files, vault/<h>/<name>, refused past maxCount.
func mailMergeSavedPaths(ctx context.Context, source MailMergeSource, maxCount int) ([]string, error) {
	paths := []string{}
	err := mailMergeFamily(ctx, source, mailVaultFamily, func(path string) error {
		paths = append(paths, path)
		if maxCount < len(paths) {
			return fmt.Errorf("%w: past %d saved files", ErrStorageMergeRefused, maxCount)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return paths, nil
}

// One month's messages: see the file header's messages row.
func mailMergeMonth(ctx context.Context, args *MailMergeArgs, settings *MailMergeSettings, erased *mailErasedView, month MailYearMonth, result *StorageMergeResult) error {
	// the destination's m/ listings this month met, by directory
	held := map[string]map[string]bool{}
	holds := func(path string) (bool, error) {
		at := strings.LastIndex(path, "/")
		directory, name := path[:at], path[at+1:]
		names, ok := held[directory]
		if !ok {
			listed, err := args.Destination.List(ctx, directory)
			if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
				return false, err
			}
			names = map[string]bool{}
			for _, listedName := range listed {
				names[listedName] = true
			}
			held[directory] = names
		}
		return names[name], nil
	}
	return mailMergeRows(ctx, args.Source, month, func(entry *protocol.IndexEntry, id Id) error {
		if _, gone := erased.erased(id); gone {
			return nil
		}
		path := MailMessagePath(month, id)
		present, err := holds(path)
		if err != nil {
			return err
		}
		if present {
			result.Kept += 1
			return nil
		}
		message, _, err := args.Source.ReadBlob(ctx, path, settings.DepositMaxByteCount)
		if mailMergeGone(err) {
			// a row whose message is gone, an erasure's since the read: nothing to carry
			return nil
		}
		if errors.Is(err, ErrMailStoreTooLarge) {
			return fmt.Errorf("%w: a message past the deposit's bound", ErrStorageMergeRefused)
		}
		if err != nil {
			return err
		}
		defer message.Close()
		tail, err := mailMergeTrailer(entry)
		if err != nil {
			return err
		}
		if settings.DepositMaxByteCount < message.Size()+int64(len(tail)) {
			return fmt.Errorf("%w: a message past the deposit's bound", ErrStorageMergeRefused)
		}
		if err := args.Destination.Deposit(ctx, BlobConcat(message, bytes.NewReader(tail))); err != nil {
			return err
		}
		result.Written += 1
		return nil
	})
}

// The source's flag ops, each month's f/ segment by segment, carried into the destination's f/ as they stand (the file
// header's flags row): an op naming a message the source erased is left behind, as readers ignore it there.
func mailMergeFlags(ctx context.Context, args *MailMergeArgs, erased *mailErasedView) error {
	names, err := args.Source.List(ctx, mailFlagFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, name := range names {
		month, ok := ParseMailYearMonth(name)
		if !ok {
			continue
		}
		segmentNames, err := args.Source.List(ctx, MailFlagDirectory(month))
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return err
		}
		for _, n := range mailSegmentNumbers(segmentNames) {
			segment, _, err := args.Source.Read(ctx, MailFlagPath(month, n), mailFlagSegmentReadMaxByteCount)
			if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrMailStoreTooLarge) {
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
				if id, err := IdFromBytes(op.GetMessageId()); err == nil {
					if _, gone := erased.erased(id); gone {
						return nil
					}
				}
				records = append(records, record)
				return nil
			})
			if len(records) == 0 {
				continue
			}
			if _, err := args.Destination.AppendFlags(ctx, month, records); err != nil {
				return err
			}
		}
	}
	return nil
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

// MailMergeDestination over an EvsRepo: its files through mailEvsStore, its deposits through EvsRepo.Deposit.
type mailMergeEvsDestination struct {
	repo     *EvsRepo
	store    *mailEvsStore
	settings *MailStoreSettings
	// the merge the engine runs, whose earlier runs' files are not created again
	merge *StorageMergeArgs
}

// The names under directory, through the destination's store.
func (self *mailMergeEvsDestination) List(ctx context.Context, directory string) ([]string, error) {
	return self.store.List(ctx, directory)
}

// This device's deposit of plaintext into the destination's repo.
func (self *mailMergeEvsDestination) Deposit(ctx context.Context, plaintext BlobSource) error {
	reader := NewBlobReader(plaintext)
	defer reader.Close()
	_, err := self.repo.Deposit(ctx, &EvsDepositArgs{Body: reader, Size: plaintext.Size(), Committed: true})
	return err
}

// path created holding content where it stands absent, by a path CAS on none. One an earlier run of the merge created
// stays as the destination's people left it, a password or a forwarding address they removed since among them.
func (self *mailMergeEvsDestination) Create(ctx context.Context, path string, content []byte) (bool, error) {
	if landed, err := storageMergeLandedBytes(ctx, self.merge, self.store.refName, path, content); err != nil || landed {
		return false, err
	}
	_, err := self.store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content}})
	if mailStoreConflictOn(err, path) {
		return false, nil
	}
	return err == nil, err
}

// path created holding content where it never stood: evs holds the write to a path of no history, a removal in it too.
func (self *mailMergeEvsDestination) CreateOnce(ctx context.Context, path string, content BlobSource) (bool, error) {
	_, err := self.store.Write(ctx, []*mailStoreWrite{{Path: path, Source: content, CreateOnce: true}})
	if mailStoreConflictOn(err, path) || errors.Is(err, ErrEvsPathMoved) {
		return false, nil
	}
	return err == nil, err
}

// Op records appended to month's f/ by a writer that keeps each as it stands.
func (self *mailMergeEvsDestination) AppendFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	identity := self.repo.Client().args.Identity()
	if identity == nil {
		return 0, ErrSidecarNoIdentity
	}
	writer := NewMailFlagWriter(self.store, NewMailHlc(self.repo.Client().clock), identity.SidecarId, self.settings)
	return writer.Carry(ctx, month, records)
}

// The rights this device's own verified state gives it on repoId through client: ErrStorageMergeRefused where they
// do not hold required, or no verified state or identity answers.
func storageMergeMailRights(client *EvsClient, repoId Id, required AclEvsRights) error {
	view, err := client.verifier.config()
	if err != nil {
		return fmt.Errorf("%w: no verified state: %v", ErrStorageMergeRefused, err)
	}
	holder, ok := view.(interface{ Acl() (*AclState, error) })
	if !ok || client.args.Identity == nil {
		return fmt.Errorf("%w: no verified state", ErrStorageMergeRefused)
	}
	acl, err := holder.Acl()
	if err != nil || acl == nil {
		return fmt.Errorf("%w: no verified state", ErrStorageMergeRefused)
	}
	identity := client.args.Identity()
	if identity == nil {
		return fmt.Errorf("%w: no identity", ErrStorageMergeRefused)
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
	settings := DefaultMailMergeSettings()
	if args.Settings != nil && args.Settings.Mail != nil {
		settings = args.Settings.Mail
	}
	storeSettings := DefaultMailStoreSettings()
	return MailMerge(ctx, &MailMergeArgs{
		Source: newMailEvsStore(args.Source, nil, storeSettings),
		Destination: &mailMergeEvsDestination{
			repo: args.Destination, store: newMailEvsStore(args.Destination, nil, storeSettings), settings: storeSettings, merge: args,
		},
		Settings: settings,
	})
}
