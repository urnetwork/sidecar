//go:build !ios_extension && !sidecar_http

// A member's vault merged as a singleton (§11.12's vault row, §11.13.1's boundary row, D-EVS-82; RECORD.md section 4.1,
// D-RECORD-16; owner decision 816): the storage migration engine's merge for REPO_KIND_VAULT, run by its driver, a
// device that reads the source vault and is a consented writer and a repo admin of the destination's.
//
//	source    a RecordReader of the source vault, its pins in the merge's own scratch, verifies every stream to its
//	          head as any reader does, and the merge carries what it verified: each entry once, by leaf, from the
//	          stream holding its first copy, read again for its bytes and its slot's row; and each deposit no
//	          ingester has consumed, judged by steps 2 to 6 of section 5.4 at the source's state as the source's
//	          ingester would judge it, a leaf a stream holds already, or an entry an erasure names, left out as there.
//	          One this device cannot judge stands there as it does for the ingester, and the merge refuses, naming its
//	          device, while that device holds a right in the source; once it holds none, the merge goes on without its
//	          standing deposits, counted for it in the result and alarmed (deposit_unjudged), so no device that
//	          deposits at a pin nobody retains keeps a vault from merging
//	order     every entry from the source in time order: by time_millis, writer, then seq, each writer's in seq order
//	          whatever its clock did, so its chain deposits as it was written
//	deposit   each entry keeps its bytes, its signature and its chain: the RecordEntry as stored with its slot fields
//	          out, its key and salt beside it, in batches of the format's 64 entries within DepositByteCount on the
//	          merge's own ref, ur/<sidecar_id>/merge/<migration_id> (RecordMergeStreams.MergeDeposit); a body filed
//	          apart joins it inline, as a merge stream holds no body file
//	erased    an entry the source erased or expired goes as its header alone, keyless and bodiless, since nothing
//	          opens it to deposit, so it stays erased and its writer's chain stays whole; so does an entry whose body
//	          was dropped for good, an erasure entry that stands for nothing in the source, whose writer could not erase
//	          there (recordErasureStands), and without LeaveBehind one whose body its writer holds back or that read
//	          invalid
//	held      a body that this device itself holds back at a cap (record_batch.go's bodies/) goes with its entry, read
//	          from RecordVaultMergeArgs.SourceRecord and opened against its header first. The source takes no more
//	          pushes, so nothing else would ever bring it
//	ingest    record_ingest.go's merge ingest files the merge ref in this device's merge stream in its order, under
//	          new key slots, the destination's erasures applied, its pushes cut so readers keep that order, and
//	          consumes it
//	vouched   a writer of the source that the destination's log never admitted goes where this device's merge entry
//	          there names it (record_merge_vouched.go), under the key the source's log holds for it. Its entries read as
//	          vouched for by this device
//	close     the driver signs an EvsMoved over the merge stream's head, v and C_v, the migration's id, the source
//	          store's Genesis SHA-256 and its own state's pin (SignEvsMoved), and closes the stream with it and the
//	          vouched writers' keys (RecordMergeStreams.CloseMerged); readers take the stream only then
//	          (record_reader.go's merge row)
//	resume    a rerun after a kill reads what the merge wrote, its stream and its standing deposits, and carries only
//	          the rest, in the same order: every write is create-only under a fresh id and judged by leaf, so nothing
//	          lands twice; a closed stream is a merge done. So a run whose ingest refused an entry closes nothing: the
//	          next one judges that entry anew
//	behind    RecordVaultMergeArgs.LeaveBehind: what the merge can't carry stays in the source, counted and named by
//	          its writer, where a merge without it refuses: every entry of a writer the destination's state doesn't
//	          verify and nobody vouches for, or that a compromise revocation there reaches; an entry whose right isn't
//	          judged, one an erasure hides that nobody can vouch for, a waiting deposit's among them, which stays hidden
//	          there with both answers (record_hidden_answer.go), one whose body another writer still holds back or that
//	          this device can't read, and one of another log, a gap in its writer's chain; and a deposit this device
//	          can't judge. So nothing is closed without its writers, it waits for the log's merge entry of this
//	          device's source store
//	compare   RecordVaultMergeArgs.Compare: reads both vaults as their readers do and answers how many entries of the
//	          source no reader of the destination finds, or finds without the body that the source still opens, except
//	          what an erasure on either side names, and what would stay behind. It deposits, files, consumes and closes
//	          nothing, and a stream not closed yet counts for nothing, as no reader takes it
//
// Without LeaveBehind, before it writes, the merge refuses with ErrStorageMergeRefused, which reopens the clash without merge
// (storage_migrate_merge.go): a destination whose binding holds no merge refs; a driver that is no consented writer
// and repo admin of the destination's vault, or no reader of the source's; a source or destination that is no vault,
// the team record, the directory or a ledger, an R log keeping both or skipping as RepoKind_REPO_KIND_RECORD's clash
// offers (no merge is registered for it); a source that does not read whole, or that holds an entry whose right its
// reader did not judge (record_unchecked.go), which would read as judged once merged, or an entry or a deposit that an
// erasure hides which nobody can vouch for (record_hidden.go), until a person has kept it erased or shown it again; a
// source deposit its state cannot judge yet; a source entry of
// another log than the source's, as a vault that holds a merge of its own does; an entry the destination's state
// does not verify, its writer unknown there or a compromise revocation reaching it; and past
// RecordMergeSettings.EntryCount. Once it has written, each failure goes back as it came, for the engine's rerun.
//
// Memory (§11.15; owner decision 815): a single transcript holds the carried entries in discovery order. Two
// external sorts order their locators. The transcript, temporary entries and runs share one Blob budget and
// spill to sealed scratch. Only the current batch holds unwrapped slots during deposit. Private readers drop
// opened bytes after applying each entry. On a sealed OS store, each finished private snapshot leaves two sorted
// membership indexes in the same budget. Other stores retain the original maps. A sync still holds per-entry
// state for a whole log, stream reads return complete slices, and ingest holds pending filings and settled ids.
//
// A move between two stores of their own logs binds the merge to its two clients (storage_migrate_merge_vault.go).
//
// Incomplete: within one log no daemon registers it (RegisterRecordVaultMerge), so a vault that diverged there offers
// skip alone, never a false merge. An entry the source
// expired reads expired in the destination where the merged erasure entry that named it is carried, and erased where
// none is; an entry that goes as its header alone for want of its body reads erased there too. Of a source vault
// holding a merge of its own, that merge's entries refuse or stay behind, one foreign log a merge stream. A session entry merges whole, its body read at a reader's sync rather
// than deferred (DESIGN-COMPUTE §24.5). An erasure that lands while the merge's deposits stand names only the slots of
// the streams: its entry ids reach the merge ingest's step 6 alone. A lost entry, a checkpoint leaf with no entry, has
// nothing to carry, so its writer's chain shows a gap there in the destination. RecordMergeSettings rides the seam
// (RecordVaultMergeSeam.Merge): SidecarRecordSettings (settings_mcp.go, outside this track's files) does not carry it
// yet. The readers' pins stay in the merge's scratch once it is done. No child-process working-set probe
// (sidecartest/heapprobe) measures these paths yet.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The vault merge's limits (QD-702).
type RecordMergeSettings struct {
	// The bytes of entries, keys and bodies one merge holds in memory, past which its blobs spill to the sealed
	// scratch of the mover's store: 1 MiB, within §11.15's 4 MiB working set beside the readers' own.
	MemoryByteCount int64
	// The most entries one vault's merge carries, its streams' and its deposits' together, past which it refuses
	// before it writes: 1,048,576.
	EntryCount int
	// Initial sort run and duplicate index buffer, in entries. At most one chunk of locators, zero uses the default.
	OrderRunEntryCount int
}

// The vault merge's defaults.
func DefaultRecordMergeSettings() *RecordMergeSettings {
	return &RecordMergeSettings{
		MemoryByteCount:    1024 * 1024,
		EntryCount:         1024 * 1024,
		OrderRunEntryCount: 512,
	}
}

// What a vault's merge reads and writes through: the two vaults as this device reaches each store.
type RecordVaultMergeArgs struct {
	MigrationId Id
	// This device, the merge's driver: a reader of the source vault, and a consented writer and repo admin of the
	// destination's, which deposits, ingests and signs the EvsMoved.
	SidecarId   Id
	SourceLogId Id
	Source      RecordStreams
	SourceAuth  func() RecordAuthView
	// The record's sealed directory that this device wrote the source vault from, whose held bodies the merge takes (the
	// file header's held row); nil takes none.
	SourceRecord SidecarStore
	// The destination's vault, whose streams hold the merge's refs (RecordMergeStreams), else the merge refuses.
	DestinationLogId Id
	Destination      RecordStreams
	DestinationAuth  func() RecordAuthView
	// SHA-256 of the source store's Signed Genesis, which the EvsMoved names.
	SourceGenesisSha256 []byte
	// Signs the EvsMoved as this device (Sidecar.Sign). A comparing pass signs nothing.
	Sign EvsMovedSign
	// What the merge cannot carry is left in the source, counted and named in the result, and never refuses it; or
	// nothing is written, and the result says what the destination's readers lack (the file header's last rows).
	LeaveBehind bool
	Compare     bool
	// The merge's scratch, a directory of the mover's sealed store: the readers' pins, and the blobs past
	// MemoryByteCount.
	Store    SidecarStore
	Settings *SidecarRecordSettings
	Merge    *RecordMergeSettings
	Clock    Clock
	// The push, slot and deposit ids' randomness, nil for crypto/rand's.
	Random io.Reader
	Alarm  func(alarm *RecordAlarm)
	Log    Logger
}

// What a vault's merge did.
type RecordVaultMergeResult struct {
	// Source entries this run deposited on the merge ref, those of them as their header alone, and those the
	// destination held already.
	Deposited  int
	HeaderOnly int
	Held       int
	// Entries the merge's ingest filed in the merge stream this run, and refused with an alarm.
	Filed   int
	Refused int
	// The merge stream's head its EvsMoved names, 0 for a merge that filed nothing.
	Version uint64
	// What this run left standing in the source, by depositor: of devices that hold no right there now, at pins this
	// device cannot judge.
	Unjudged []*RecordMergeUnjudged
	// What stays behind in the source, by writer in id order (RecordVaultMergeArgs.LeaveBehind and Compare).
	Behind []*RecordMergeBehind
	// Compare's: the source's entries that the destination's readers lack, or hold without their body.
	Missing int
}

// The entries of one writer that stay behind in the source.
type RecordMergeBehind struct {
	WriterSidecarId Id
	EntryCount      int
}

// Counts entries of a writer that stay behind.
func (self *RecordVaultMergeResult) leaveBehind(writerId Id, entryCount int) {
	i, found := slices.BinarySearchFunc(self.Behind, writerId, func(behind *RecordMergeBehind, writerId Id) int {
		return behind.WriterSidecarId.Cmp(writerId)
	})
	if !found {
		self.Behind = slices.Insert(self.Behind, i, &RecordMergeBehind{WriterSidecarId: writerId})
	}
	self.Behind[i].EntryCount += entryCount
}

// The deposits of one device a vault's merge left standing in its source.
type RecordMergeUnjudged struct {
	SidecarId    Id
	DepositCount int
	EntryCount   int
}

// One view lent to a batch. Only its slot is owned, nil for a header alone.
type recordMergeSourceEntry struct {
	entry BlobSource
	key   []byte
	salt  []byte
}

// Wipe the slot as soon as the binding returns, or on any earlier exit.
func (self *recordMergeSourceEntry) clear() {
	clear(self.key)
	clear(self.salt)
}

// What RecordMergeDeposit adds to a batch's bytes for one entry.
func (self *recordMergeSourceEntry) depositByteCount() int {
	return protowire.SizeTag(recordDepositBatchEntriesField) + protowire.SizeBytes(self.depositFieldsByteCount())
}

// One RecordDeposit's bytes: the entry, then its key and salt where it has them.
func (self *recordMergeSourceEntry) depositFieldsByteCount() int {
	byteCount := protowire.SizeTag(recordDepositEntryField) + protowire.SizeBytes(int(self.entry.Size()))
	if self.key != nil {
		byteCount += protowire.SizeTag(recordDepositKeyField) + protowire.SizeBytes(len(self.key)) +
			protowire.SizeTag(recordDepositSaltField) + protowire.SizeBytes(len(self.salt))
	}
	return byteCount
}

// A merge refusal before anything is written: the engine reopens the clash without merge.
func recordMergeRefused(format string, values ...any) error {
	return fmt.Errorf("%w: a vault's merge: %s", ErrStorageMergeRefused, fmt.Sprintf(format, values...))
}

// The state an auth function gives, failing closed.
func recordMergeAuth(auth func() RecordAuthView) RecordAuthView {
	if auth != nil {
		if view := auth(); view != nil {
			return view
		}
	}
	return RecordAuthUnavailable{}
}

// Merges the source vault into the destination's (the file header): what it did, ErrStorageMergeRefused before it
// writes for a merge it cannot carry whole, and any other failure as it came, for a rerun to resume.
func RecordMergeVault(ctx context.Context, args *RecordVaultMergeArgs) (*RecordVaultMergeResult, error) {
	if args == nil || args.Store == nil || args.Source == nil || args.Destination == nil {
		return nil, recordMergeRefused("no store, source or destination")
	}
	merge, ok := args.Destination.(RecordMergeStreams)
	if !ok {
		return nil, recordMergeRefused("the destination's binding holds no merge refs")
	}
	if args.Sign == nil && !args.Compare || len(args.SourceGenesisSha256) != sha256.Size {
		return nil, recordMergeRefused("no signer, or no source Genesis's SHA-256, for the EvsMoved")
	}
	run := newRecordVaultMerge(args)
	run.merge = merge
	if args.Compare {
		return run.compare(ctx)
	}
	return run.run(ctx)
}

// A run on args, its defaults filled in and its states as they are now.
func newRecordVaultMerge(args *RecordVaultMergeArgs) *recordVaultMerge {
	run := &recordVaultMerge{
		args:             args,
		result:           &RecordVaultMergeResult{},
		sourceAuth:       recordMergeAuth(args.SourceAuth),
		destinationAuth:  recordMergeAuth(args.DestinationAuth),
		writerIdUnmerged: map[Id]error{},
	}
	run.settings = args.Settings
	if run.settings == nil {
		run.settings = defaultSidecarRecordSettings()
	}
	run.limits = args.Merge
	if run.limits == nil {
		run.limits = DefaultRecordMergeSettings()
	}
	run.log = args.Log
	if run.log == nil {
		run.log = NewNoopLogger()
	}
	run.vouch()
	return run
}

// One run of a vault's merge.
type recordVaultMerge struct {
	args     *RecordVaultMergeArgs
	merge    RecordMergeStreams
	settings *SidecarRecordSettings
	limits   *RecordMergeSettings
	log      Logger
	result   *RecordVaultMergeResult
	// both states as the run started
	sourceAuth      RecordAuthView
	destinationAuth RecordAuthView
	// the source's writers this device vouches for, nil where the log holds no merge entry of its own for this source
	// and migration, and their keys, which the close carries
	vouched    *recordMergeVouched
	writerKeys [][]byte
	// why the destination takes no entry of a writer of the source's, nil for one it takes
	writerIdUnmerged map[Id]error
	// one signed header of each writer of the source's, as its reader verified it
	writerSigned map[Id][]byte
	// what the source's erasures hide that nobody can vouch for (record_hidden.go), nil for none
	sourceHidden *recordHidden
	// the counters in this device's own source stream of the entries whose bodies it holds back
	heldCounters map[uint64]bool
	// the merge's scratch, and the budget its blobs share
	scratch SidecarStore
	budget  *BlobBudget
	// the source's entries in discovery order, never used across retries
	data *recordMergeTranscript
	// what the merge wrote before this run: some deposit or push, which turns a refusal into a failure to rerun
	written bool
}

// Keep an ordinary operation error unchanged when cleanup succeeded.
func recordMergeCloseError(err error, closeErr error) error {
	if closeErr == nil {
		return err
	}
	if err == nil {
		return closeErr
	}
	return errors.Join(err, closeErr)
}

// A refusal before the merge wrote anything, else the failure as it came, for the engine's rerun.
func (self *recordVaultMerge) refuse(format string, values ...any) error {
	if self.written {
		return fmt.Errorf("record: a vault's merge: %s", fmt.Sprintf(format, values...))
	}
	return recordMergeRefused(format, values...)
}

// Finds whom the log lets this device vouch for in this merge, each by the key the source's log holds.
func (self *recordVaultMerge) vouch() {
	merge, ok := recordMergeEntryOf(self.destinationAuth, self.args.SourceGenesisSha256)
	if !ok || !merge.GivesOver(self.args.SidecarId) || merge.MigrationId != self.args.MigrationId {
		return
	}
	for _, writer := range merge.Writers {
		key := self.sourceAuth.IdentityKey(writer.SidecarId)
		if len(key) != 0 && bridge.SigningKeyHash(key) == writer.IdentityKeySha256 {
			self.writerKeys = append(self.writerKeys, bytes.Clone(key))
		}
	}
	self.vouched = newRecordMergeVouched(merge, self.writerKeys)
}

// Refuses a source or destination that is no member's vault, and a source this device doesn't read.
func (self *recordVaultMerge) checkVaults() error {
	args, destinationAuth, sourceAuth := self.args, self.destinationAuth, self.sourceAuth
	if !recordLogIsAVault(destinationAuth, args.DestinationLogId) || !recordLogIsAVault(sourceAuth, args.SourceLogId) ||
		recordIsTeamLog(destinationAuth, args.DestinationLogId) || recordIsTeamLog(sourceAuth, args.SourceLogId) {
		return recordMergeRefused("only a member's vault merges; an R log keeps both or skips")
	}
	if !sourceAuth.Reads(args.SourceLogId, args.SidecarId) {
		return recordMergeRefused("this device reads no source vault")
	}
	return nil
}

// Opens the merge's scratch, one directory a migration, and lists the bodies this device holds back in the source.
func (self *recordVaultMerge) openScratch() error {
	if err := self.listHeldBodies(); err != nil {
		return err
	}
	scratch, err := self.args.Store.Directory("record-merge", "")
	if err == nil {
		scratch, err = scratch.Directory(self.args.MigrationId.String(), "")
	}
	if err != nil {
		return err
	}
	self.scratch = scratch
	self.budget = NewBlobBudget(self.limits.MemoryByteCount)
	return nil
}

// The file header's steps, from what the merge wrote before.
func (self *recordVaultMerge) run(ctx context.Context) (*RecordVaultMergeResult, error) {
	args, destinationAuth := self.args, self.destinationAuth
	if err := self.checkVaults(); err != nil {
		return nil, err
	}
	if !recordIngests(destinationAuth, args.SidecarId, args.DestinationLogId) || !destinationAuth.Admins(args.DestinationLogId, args.SidecarId) {
		return nil, recordMergeRefused("this device is no consented writer and repo admin of the destination's vault")
	}
	if args.LeaveBehind && self.vouched == nil {
		// closed now, the stream would go without the writers the entry is to name
		return nil, fmt.Errorf("record: a vault's merge: this device's state holds no merge entry of its own for the source store yet")
	}
	stream, err := readRecordMergeStream(ctx, self.merge, args.DestinationLogId, args.SidecarId, args.MigrationId)
	if err != nil {
		return nil, err
	}
	if stream.head != nil && stream.head.Moved != nil {
		if err := self.useClosedStream(destinationAuth, stream.head); err != nil {
			return nil, err
		}
		return self.result, nil
	}
	if err := self.openScratch(); err != nil {
		return nil, err
	}
	standing, err := self.standingLeaves(ctx)
	if err != nil {
		return nil, err
	}
	self.written = (stream.head != nil && 0 < stream.head.Version) || 0 < standing.count
	snapshot, err := self.readLog(ctx, "destination", args.Destination, args.DestinationAuth, args.DestinationLogId)
	if err != nil {
		return nil, recordMergeCloseError(err, standing.close())
	}
	destination, err := self.membership(ctx, snapshot)
	if err != nil {
		return nil, recordMergeCloseError(err, standing.close())
	}
	err = self.transfer(ctx, stream, standing, destination)
	if err := recordMergeCloseError(err, standing.close()); err != nil {
		return nil, recordMergeCloseError(err, destination.close())
	}
	if err := ctx.Err(); err != nil {
		return nil, recordMergeCloseError(err, destination.close())
	}
	ingest := &recordMergeIngest{
		sidecarId:   args.SidecarId,
		logId:       args.DestinationLogId,
		migrationId: args.MigrationId,
		sourceLogId: args.SourceLogId,
		streams:     self.merge,
		auth:        destinationAuth,
		vouched:     self.vouched,
		erased:      destination.erased,
		holds:       destination.holds,
		settings:    self.settings,
		store:       self.scratch,
		budget:      self.budget,
		random:      args.Random,
		alarm:       args.Alarm,
	}
	outcome, err := ingest.ingest(ctx)
	if outcome != nil {
		self.result.Filed += outcome.Filed
		self.result.Refused += outcome.Refused
	}
	if err == nil && 0 < outcome.Refused {
		// closed now, the stream could never take what the next run finds of them
		err = fmt.Errorf("record: a vault's merge: %d entries refused at their filing, for a later run to judge", outcome.Refused)
	}
	if err == nil && 0 < outcome.Left {
		err = fmt.Errorf("record: a vault's merge: %d deposits left standing for a later run", outcome.Left)
	}
	if err := recordMergeCloseError(err, destination.close()); err != nil {
		return nil, err
	}
	left, err := self.standingLeaves(ctx)
	if err != nil {
		return nil, err
	}
	if err := left.close(); err != nil {
		return nil, err
	}
	if 0 < left.count {
		return nil, fmt.Errorf("record: a vault's merge: %d entries still deposited for a later run", left.count)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return self.result, self.closeStream(ctx)
}

// Close the entire transcript before ingest starts, on success and on errors. A later run reconstructs its
// order from the source and skips the destination's standing deposits and filed leaves only after sorting.
func (self *recordVaultMerge) transfer(ctx context.Context, stream *recordMergeStreamRead, standing *recordMergeLeafSet, destination *recordMergeMembership) (err error) {
	source, err := self.readLog(ctx, "source", self.args.Source, self.args.SourceAuth, self.args.SourceLogId)
	if err != nil {
		return err
	}
	self.writerSigned, self.sourceHidden = source.writerSigned, source.hidden
	data, err := newRecordMergeTranscript(self.scratch, self.budget)
	if err != nil {
		return err
	}
	self.data = data
	defer func() {
		self.data = nil
		err = recordMergeCloseError(err, data.close())
	}()
	if err := self.carryStreams(ctx, source); err != nil {
		return err
	}
	membership, err := self.membership(ctx, source)
	if err != nil {
		return err
	}
	err = self.carryDeposits(ctx, membership, func(header *StoredRecordHeader, entry *RecordDepositedEntry) error {
		if !self.args.LeaveBehind && self.sourceHidden.hidesDeposited(header) {
			// its source would hide it once it is taken in, and here nothing would
			return self.refuse("the source vault holds a deposit an erasure hides that nobody can vouch for")
		}
		if self.args.LeaveBehind {
			writerId := recordIdOf(header.Header.GetWriterSidecarId())
			if reason := self.depositUnmerged(header, entry.Signed); reason != nil {
				self.leaveBehind(writerId, 1, reason)
				return nil
			}
		}
		key, salt := entry.Key, entry.Salt
		named := header.Kind() != RecordKindErasure
		if !named {
			// an erasure that came by deposit names nothing (recordErasureStands): its header alone goes on
			key, salt = nil, nil
		}
		blob, err := recordMergeEntryBlob(self.scratch, self.budget, entry.Entry, !named, nil)
		if err != nil {
			return err
		}
		return data.add(ctx, header, blob, key, salt)
	})
	if err := recordMergeCloseError(err, membership.close()); err != nil {
		return err
	}
	if self.limits.EntryCount < data.count {
		return self.refuse("%d entries, past %d", data.count, self.limits.EntryCount)
	}
	if err := data.finish(); err != nil {
		return err
	}
	return self.deposit(ctx, stream, standing, destination)
}

// What survives a private reader's only Sync. No view or hook borrows the reader. The source keeps its
// verified placements through the independent second read. The destination needs only membership.
type recordMergeSnapshot struct {
	complete bool
	// every entry in read order, those whose right was not judged in their places
	ordered        []*RecordReadEntry
	streamPushes   map[Id][]*RecordReadPush
	leafEntries    map[[sha256.Size]byte]*RecordReadEntry
	erasedEntryIds map[Id]bool
	// the writers of the entries whose right was not judged, in id order (record_unchecked.go)
	unjudgedWriterIds []Id
	// how many entries an ERASE hides that nobody can vouch for (record_hidden.go)
	hiddenCount int
	// what those ERASEs name and what a person answered them, nil for none
	hidden *recordHidden
	// one signed header of each writer, by which another log's state judges whether it takes that writer's entries: the
	// entries above come without theirs
	writerSigned map[Id][]byte
}

// Collapse to exactly RecordReader.Holds and RecordReader.Erased. Keep every leaf key, even a lost leaf,
// and both the explicit erasures (including ids with no entry) and every entry whose key is gone.
func (self *recordMergeSnapshot) releasePlaces() {
	for _, entry := range self.ordered {
		if entry.State.KeyGone() {
			self.erasedEntryIds[entry.EntryId] = true
		}
	}
	for leaf := range self.leafEntries {
		self.leafEntries[leaf] = nil
	}
	self.streamPushes, self.ordered = nil, nil
}

// Whether a stream holds the leaf, including after its place was released.
func (self *recordMergeSnapshot) holds(leaf [sha256.Size]byte) bool {
	_, held := self.leafEntries[leaf]
	return held
}

// Whether this id is erased, after releasePlaces.
func (self *recordMergeSnapshot) erased(entryId Id) bool {
	return self.erasedEntryIds[entryId]
}

// Verify the log and take its snapshot. A failed sync still releases all opened bodies.
func (self *recordVaultMerge) readLog(ctx context.Context, name string, streams RecordStreams, auth func() RecordAuthView, logId Id) (*recordMergeSnapshot, error) {
	store, err := self.scratch.Directory(name, "")
	if err != nil {
		return nil, err
	}
	reader := NewRecordReader(&RecordReaderArgs{
		SidecarId: self.args.SidecarId,
		Store:     store,
		Streams:   func() RecordStreams { return streams },
		Auth:      auth,
		Alarm:     self.args.Alarm,
		Clock:     self.args.Clock,
		Settings:  self.settings,
		Log:       self.log,
	})
	reader.forVaultMerge = true
	err = reader.Sync(ctx, logId)
	snapshot, closeErr := reader.takeMergeSnapshot(logId)
	if closeErr != nil {
		return nil, recordMergeCloseError(err, closeErr)
	}
	if err != nil {
		if errors.Is(err, ErrRecordNotReader) {
			return nil, self.refuse("this device reads no %s vault", name)
		}
		return nil, err
	}
	return snapshot, nil
}

// Transfer the tables the merge uses, leaving the reader's chain, coverage, counter and pin indexes behind.
// Close spilled bodies in discovery order, retaining the first error even when the sync also failed.
func (self *RecordReader) takeMergeSnapshot(logId Id) (*recordMergeSnapshot, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if !self.forVaultMerge || log == nil {
		return nil, fmt.Errorf("record: no private vault snapshot")
	}
	delete(self.logs, logId)
	var first error
	for _, entry := range log.shownWithLock() {
		if entry.CommittedBlob != nil {
			if err := entry.CommittedBlob.Close(); err != nil && first == nil {
				first = err
			}
			entry.CommittedBlob, entry.BodyBlob = nil, nil
		}
		recordClearOpenedBytes(entry)
	}
	if first != nil {
		return nil, first
	}
	unjudgedWriterIds := map[Id]bool{}
	for _, entry := range log.apart {
		unjudgedWriterIds[recordIdOf(entry.Header.Header.GetWriterSidecarId())] = true
	}
	hiddenCount := 0
	for _, entry := range log.shownWithLock() {
		if entry.State == RecordEntryHidden {
			hiddenCount += 1
		}
	}
	return &recordMergeSnapshot{
		complete:          log.complete,
		ordered:           log.shownWithLock(),
		streamPushes:      log.streamPushes,
		leafEntries:       log.leafEntries,
		erasedEntryIds:    log.erasedEntryIds,
		unjudgedWriterIds: slices.SortedFunc(maps.Keys(unjudgedWriterIds), Id.Cmp),
		hiddenCount:       hiddenCount,
		hidden:            log.hidden,
		writerSigned:      log.writerSigned,
	}, nil
}

// Wipe the parser's unwrapped slot copies at the end of a visit.
func recordMergeClearDeposits(entries []*RecordDepositedEntry) {
	for _, entry := range entries {
		clear(entry.Key)
		clear(entry.Salt)
	}
}

// The leaves the merge ref's standing deposits hold: what an earlier run deposited and no ingest filed yet.
func (self *recordVaultMerge) standingLeaves(ctx context.Context) (*recordMergeLeafSet, error) {
	leaves := self.newLeafSet()
	err := self.merge.ReadMergeDeposits(ctx, self.args.DestinationLogId, self.args.SidecarId, self.args.MigrationId, func(deposit *RecordStreamDepositVersion) error {
		entries, err := recordMergeBatchParse(deposit.Batch, self.settings.DepositByteCount)
		if errors.Is(err, ErrRecordDepositInvalid) {
			// the ingest consumes it with its alarm
			return nil
		}
		if err != nil {
			return err
		}
		defer recordMergeClearDeposits(entries)
		for _, entry := range entries {
			if header, _, err := recordSignedHeader(entry.Signed); err == nil {
				if _, err := leaves.add(ctx, header.LeafHash()); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, recordMergeCloseError(err, leaves.close())
	}
	return leaves, nil
}

// The source's verified entries from its streams (the file header's source and erased rows): each from its first
// copy in a stream of a writer's, its bytes and its slot's row read again, a body apart fetched and joined.
func (self *recordVaultMerge) carryStreams(ctx context.Context, log *recordMergeSnapshot) error {
	args := self.args
	if !log.complete {
		return self.refuse("the source vault did not read whole")
	}
	if len(log.unjudgedWriterIds) != 0 && !args.LeaveBehind {
		// a merged entry reads as judged in its source's log (record_reader.go), which these were not
		return self.refuse("the source vault holds entries of %v whose right is not judged", log.unjudgedWriterIds)
	}
	if log.hiddenCount != 0 && !args.LeaveBehind {
		// carried they would be shown again, and left without their text they would be erased for good
		return self.refuse("the source vault holds %d entries an erasure hides that nobody can vouch for", log.hiddenCount)
	}
	firstCopy, err := self.firstCopies(ctx)
	if err != nil {
		return err
	}
	remaining := map[Id]int{}
	streamIds := []Id{}
	// the entries that stay behind
	behind := map[[sha256.Size]byte]bool{}
	for _, entry := range log.ordered {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Header == nil || entry.State == RecordEntryLost {
			continue
		}
		if args.LeaveBehind {
			if reason := self.unmerged(entry, firstCopy); reason != nil {
				self.leaveBehind(recordIdOf(entry.Header.Header.GetWriterSidecarId()), 1, reason)
				behind[entry.Leaf] = true
				continue
			}
		} else if _, other := entry.SourceLogId(); other {
			return self.refuse("a source entry of another log, as a vault holding a merge of its own holds")
		}
		entryCopy := firstCopy(entry)
		if entryCopy == nil {
			return self.refuse("a source entry in no writer's stream")
		}
		streamId := entryCopy.StreamSidecarId
		if remaining[streamId] == 0 {
			streamIds = append(streamIds, streamId)
		}
		remaining[streamId] += 1
	}
	slices.SortFunc(streamIds, func(a Id, b Id) int { return a.Cmp(b) })
	for _, streamId := range streamIds {
		if err := ctx.Err(); err != nil {
			return err
		}
		versions, err := args.Source.ReadStream(ctx, args.SourceLogId, streamId, 0)
		if err != nil {
			return err
		}
		err = func() (err error) {
			defer func() { err = recordMergeCloseError(err, recordMergeCloseVersions(versions)) }()
			pushes := log.streamPushes[streamId]
			for _, version := range versions {
				if err := ctx.Err(); err != nil {
					return err
				}
				// ReadStream gives oldest first. Each verified push is used at most once, and a
				// missing push or path leaves its first copies outstanding. Never accept a new place.
				for len(pushes) > 0 && pushes[0].Version < version.Version {
					pushes = pushes[1:]
				}
				if len(pushes) == 0 || pushes[0].Version != version.Version {
					continue
				}
				places := map[string]*RecordReadEntry{}
				for _, leaf := range pushes[0].Leaves {
					entry := log.leafEntries[leaf.Leaf]
					if entry == nil || entry.Header == nil || entry.State == RecordEntryLost || behind[leaf.Leaf] {
						continue
					}
					entryCopy := firstCopy(entry)
					if entryCopy != nil && entryCopy.StreamSidecarId == streamId && entryCopy.Version == version.Version {
						places[entryCopy.Path] = entry
					}
				}
				pushes = pushes[1:]
				var slotRows map[uint32][]byte
				for _, streamEntry := range version.Entries {
					entry := places[streamEntry.Path]
					if entry == nil {
						continue
					}
					if slotRows == nil {
						rows, err := self.readSlot(ctx, version.SlotId)
						if err != nil {
							return err
						}
						slotRows = rows
					}
					if err := self.carryCopy(ctx, streamId, version, streamEntry, entry, slotRows); err != nil {
						return err
					}
					delete(places, streamEntry.Path)
					remaining[streamId] -= 1
				}
			}
			return nil
		}()
		if err != nil {
			return err
		}
		if 0 < remaining[streamId] {
			return self.refuse("%d source entries the source's stream no longer holds", remaining[streamId])
		}
	}
	return nil
}

// Close every returned entry, retaining the first removal error without growing an error list.
func recordMergeCloseVersions(versions []*RecordStreamVersion) error {
	var first error
	for _, version := range versions {
		if version == nil {
			continue
		}
		for _, entry := range version.Entries {
			if entry != nil && entry.Entry != nil {
				if err := entry.Entry.Close(); err != nil && first == nil {
					first = err
				}
			}
		}
	}
	return first
}

// The rows of a source slot, none for one gone.
func (self *recordVaultMerge) readSlot(ctx context.Context, slotId Id) (map[uint32][]byte, error) {
	rows := map[uint32][]byte{}
	slot, err := self.args.Source.ReadSlot(ctx, self.args.SourceLogId, slotId)
	if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	for _, row := range slot.Rows {
		rows[row.KeyIndex] = row.Row
	}
	return rows, nil
}

// Whether the source's entry is an erasure that erases nothing there: it names nothing (recordErasureStands), or its
// writer was removed as compromised, so that it only hides (record_hidden.go), and a person may have shown the texts
// again, which merged it would erase.
func (self *recordVaultMerge) erasesNothing(entry *RecordReadEntry) bool {
	if entry.Kind() != RecordKindErasure {
		return false
	}
	_, compromised := self.sourceAuth.CompromisedSince(recordIdOf(entry.Header.Header.GetWriterSidecarId()))
	return compromised || !recordErasureStands(self.sourceAuth, self.args.SourceLogId, entry)
}

// One source entry from its copy: keyed, its body inline or joined from its file, where the source reads it with its
// body or this device holds that back; else its header alone (the file header's erased and held rows).
func (self *recordVaultMerge) carryCopy(ctx context.Context, streamId Id, version *RecordStreamVersion, streamEntry *RecordStreamEntry, entry *RecordReadEntry, slotRows map[uint32][]byte) (err error) {
	signed, err := recordEntrySignedOf(streamEntry.Entry)
	if err != nil {
		return err
	}
	header, _, err := recordSignedHeader(signed)
	if err != nil || header.LeafHash() != entry.Leaf {
		return self.refuse("a source stream holding another entry than its reader verified")
	}
	index := slices.IndexFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool {
		return entryCopy.StreamSidecarId == streamId && entryCopy.Version == version.Version && entryCopy.Path == streamEntry.Path
	})
	if index < 0 {
		return self.refuse("a source copy its reader did not hold")
	}
	entryCopy := entry.Copies[index]
	withheld := recordMergeWithheld(entry, entryCopy)
	keyed := recordMergeKeyed(entry)
	if withheld {
		keyed = self.holdsBody(entryCopy)
	}
	if self.erasesNothing(entry) {
		// its header alone, since a reader of the destination takes each merged one as judged in the source
		keyed = false
	}
	var key, salt []byte
	if keyed {
		row, ok := slotRows[entryCopy.KeyIndex]
		if !ok || entryCopy.SlotId != version.SlotId {
			// its key went since the source's reader read it: an erasure, which leaves its header alone
			keyed = false
		} else if key, salt, err = RecordSlotRowSplit(row); err != nil {
			return self.refuse("a source slot row out of shape")
		}
	}
	defer clear(key)
	defer clear(salt)
	var joined *Blob
	if keyed && entry.BodyApart {
		body, unusable, err := self.readBodyApart(ctx, entryCopy, withheld, header, key, salt)
		if err != nil {
			return err
		}
		if unusable != nil && self.args.LeaveBehind {
			self.leaveBehind(recordIdOf(header.Header.GetWriterSidecarId()), 1, unusable)
			return nil
		}
		joined, keyed = body, unusable == nil
	}
	if joined != nil {
		defer func() { err = recordMergeCloseError(err, joined.Close()) }()
	}
	var joinedSource BlobSource
	if joined != nil {
		joinedSource = joined
	}
	blob, err := recordMergeEntryBlob(self.scratch, self.budget, streamEntry.Entry, !keyed, joinedSource)
	if err != nil {
		return err
	}
	if !keyed {
		key, salt = nil, nil
	}
	return self.data.add(ctx, header, blob, key, salt)
}

// The source's deposits no ingester consumed (the file header's source row): take gets each entry that steps 2 to 6
// pass at the source's state, whose leaf no stream holds, keyed, its bytes lent for the call.
func (self *recordVaultMerge) carryDeposits(ctx context.Context, source *recordMergeMembership, take func(header *StoredRecordHeader, entry *RecordDepositedEntry) error) (err error) {
	args, sourceAuth := self.args, self.sourceAuth
	leaves := args.LeaveBehind || args.Compare
	refs, err := args.Source.DepositRefs(ctx, args.SourceLogId)
	if err != nil {
		return err
	}
	slices.SortFunc(refs, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	// Holds already includes every verified stream leaf. Index only the additional accepted deposits.
	carried := self.newLeafSet()
	defer func() { err = recordMergeCloseError(err, carried.close()) }()
	for _, ref := range refs {
		unjudged := &RecordMergeUnjudged{SidecarId: ref.SidecarId}
		err := args.Source.ReadDeposits(ctx, args.SourceLogId, ref.SidecarId, nil, func(deposit *RecordStreamDepositVersion) error {
			entries, err := RecordDepositBatchParse(deposit.Batch, self.settings.DepositByteCount)
			if errors.Is(err, ErrRecordDepositInvalid) {
				// the source's ingester consumes it unrecorded
				return nil
			}
			if err != nil {
				return err
			}
			defer recordMergeClearDeposits(entries)
			right, err := recordDepositRightOf(sourceAuth, args.SourceLogId, ref.SidecarId, deposit, self.settings)
			if errors.Is(err, ErrRecordAuthAhead) && !leaves {
				return self.refuse("a source deposit whose pin the source's state has not reached")
			}
			if err != nil && !errors.Is(err, ErrRecordAuthAhead) && !errors.Is(err, ErrRecordAuthNotRetained) {
				// the state did not read, which another run may
				return fmt.Errorf("record: a vault's merge: device %s's source deposit: %w", ref.SidecarId, err)
			}
			if err != nil && !leaves && (sourceAuth.Deposits(args.SourceLogId, ref.SidecarId) || sourceAuth.Writes(args.SourceLogId, ref.SidecarId)) {
				// it stands in the source, which this merge closes: carried by none, it would go with it
				return self.refuse("device %s has a source deposit this device cannot judge: %s", ref.SidecarId, err)
			}
			if err != nil {
				unjudged.DepositCount += 1
				unjudged.EntryCount += len(entries)
				if leaves {
					self.leaveBehind(ref.SidecarId, len(entries), err)
				}
				return nil
			}
			if right.view == nil {
				// off the source's chain: the source's ingester refuses it
				return nil
			}
			for _, entry := range entries {
				header, verdict, _ := recordJudgeDeposited(right, args.SourceLogId, ref.SidecarId, deposit, entry)
				if verdict == recordDepositKept {
					return fmt.Errorf("record: a vault's merge: a source deposit that did not read")
				}
				if verdict == recordDepositRefused {
					continue
				}
				leaf := header.LeafHash()
				if held, err := source.holds(ctx, leaf); err != nil {
					return err
				} else if held {
					continue
				}
				if erased, err := source.erased(ctx, recordIdOf(header.Header.GetEntryId())); err != nil {
					return err
				} else if erased {
					continue
				}
				added, err := carried.add(ctx, leaf)
				if err != nil {
					return err
				}
				if !added {
					continue
				}
				if err := take(header, entry); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if 0 < unjudged.DepositCount {
			self.result.Unjudged = append(self.result.Unjudged, unjudged)
			if args.Alarm != nil {
				args.Alarm(&RecordAlarm{Reason: SidecarRecordAlarmDepositUnjudged, LogId: args.SourceLogId, SidecarId: &unjudged.SidecarId})
			}
		}
	}
	return nil
}

// The entries no earlier run deposited or filed and the destination does not hold, in order, in batches of the
// format's 64 entries within DepositByteCount, an entry past it alone, each on the merge ref.
func (self *recordVaultMerge) deposit(ctx context.Context, stream *recordMergeStreamRead, standing *recordMergeLeafSet, destination *recordMergeMembership) error {
	batch := []*recordMergeSourceEntry{}
	batchByteCount := 0
	release := func() {
		for _, entry := range batch {
			entry.clear()
		}
		clear(batch)
		batch = batch[:0]
		batchByteCount = 0
	}
	defer release()
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := self.depositBatch(ctx, batch); err != nil {
			return err
		}
		self.written = true
		self.result.Deposited += len(batch)
		for _, entry := range batch {
			if entry.key == nil {
				self.result.HeaderOnly += 1
			}
		}
		release()
		return ctx.Err()
	}
	sorter := self.orderRuns()
	err := sorter.order(ctx, func(emit mergeOrderVisit) error {
		return self.checkDestination(ctx, emit)
	}, func(row mergeOrderRow) error {
		if stream.leaves[row.Leaf] {
			return nil
		}
		if held, err := standing.has(ctx, row.Leaf); err != nil || held {
			return err
		}
		if held, err := destination.holds(ctx, row.Leaf); err != nil {
			return err
		} else if held {
			self.result.Held += 1
			return nil
		}
		captured, entry, err := self.data.read(int64(row.Ordinal))
		if err != nil {
			return err
		}
		if captured != row {
			entry.clear()
			return fmt.Errorf("record: a vault merge order refers to a different captured entry")
		}
		byteCount := entry.depositByteCount()
		if 0 < len(batch) && (recordDepositEntryCount <= len(batch) || self.settings.DepositByteCount < batchByteCount+byteCount) {
			if err := flush(); err != nil {
				entry.clear()
				return err
			}
		}
		batch = append(batch, entry)
		batchByteCount += byteCount
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// One merge deposit of entries, its batch a view over their blobs: each RecordDeposit's framing, key and salt in
// memory around its entry, as proto.Marshal writes the batch deterministically.
func (self *recordVaultMerge) depositBatch(ctx context.Context, entries []*recordMergeSourceEntry) error {
	parts := []BlobSource{}
	framings := [][]byte{}
	defer func() {
		for _, framing := range framings {
			clear(framing)
		}
	}()
	for _, entry := range entries {
		before := protowire.AppendTag(nil, recordDepositBatchEntriesField, protowire.BytesType)
		before = protowire.AppendVarint(before, uint64(entry.depositFieldsByteCount()))
		before = protowire.AppendTag(before, recordDepositEntryField, protowire.BytesType)
		before = protowire.AppendVarint(before, uint64(entry.entry.Size()))
		// One allocation so growing the framing cannot strand a copy of the key.
		after := make([]byte, 0, RecordSlotRowByteCount+4)
		if entry.key != nil {
			after = protowire.AppendTag(after, recordDepositKeyField, protowire.BytesType)
			after = protowire.AppendBytes(after, entry.key)
			after = protowire.AppendTag(after, recordDepositSaltField, protowire.BytesType)
			after = protowire.AppendBytes(after, entry.salt)
		}
		framings = append(framings, before, after)
		parts = append(parts, BlobOf(before), entry.entry, BlobOf(after))
	}
	pushId, err := recordDrawId(self.args.Random)
	if err != nil {
		return err
	}
	depositId, err := recordDrawId(self.args.Random)
	if err != nil {
		return err
	}
	deposit := &RecordStreamDeposit{
		PushId:             pushId,
		DepositorSidecarId: self.args.SidecarId,
		DepositId:          depositId,
		Batch:              BlobConcat(parts...),
		AuthPin:            self.destinationAuth.Pin(),
	}
	testHookBarrier("record.merge.deposit.before", recordChainIdText(self.args.DestinationLogId))
	_, err = self.merge.MergeDeposit(ctx, self.args.DestinationLogId, self.args.MigrationId, deposit)
	testHookBarrier("record.merge.deposit.after", recordChainIdText(self.args.DestinationLogId))
	return err
}

// The close row: the merge stream's head signed into an EvsMoved and the stream closed with it, nothing to close for a
// merge that filed nothing.
func (self *recordVaultMerge) closeStream(ctx context.Context) error {
	args := self.args
	heads, err := self.merge.MergedStreams(ctx, args.DestinationLogId)
	if err == nil {
		err = recordMergesJudged(heads)
	}
	if err != nil {
		return err
	}
	var head *RecordMergeHead
	for _, candidate := range heads {
		if candidate.SidecarId == args.SidecarId && candidate.MigrationId == args.MigrationId {
			head = candidate
		}
	}
	if head == nil || head.Version == 0 {
		return nil
	}
	if head.Moved != nil {
		return self.useClosedStream(self.destinationAuth, head)
	}
	if head.RefId == (Id{}) || len(head.Chain) != sha256.Size {
		return fmt.Errorf("record: a vault's merge: a merge stream whose binding states no ref id or chain value")
	}
	moved, err := SignEvsMoved(args.Sign, &EvsMovedArgs{
		RepoId:              args.DestinationLogId,
		RefId:               head.RefId,
		Version:             head.Version,
		Chain:               [sha256.Size]byte(head.Chain),
		MigrationId:         args.MigrationId,
		SourceGenesisSha256: args.SourceGenesisSha256,
		Auth:                self.destinationAuth.Pin(),
	})
	if err != nil {
		return err
	}
	testHookBarrier("record.merge.close.before", recordChainIdText(args.DestinationLogId))
	err = self.merge.CloseMerged(ctx, args.DestinationLogId, args.MigrationId, moved, self.writerKeys)
	testHookBarrier("record.merge.close.after", recordChainIdText(args.DestinationLogId))
	if err != nil {
		return err
	}
	self.result.Version = head.Version
	return nil
}

// A retry can use a closed stream only if its signed boundary belongs to this migration and source store.
func (self *recordVaultMerge) useClosedStream(destinationAuth RecordAuthView, head *RecordMergeHead) error {
	boundary, _, err := recordMergeBoundary(destinationAuth, self.args.DestinationLogId, head)
	if err != nil {
		return err
	}
	if !bytes.Equal(boundary.SourceGenesisSha256, self.args.SourceGenesisSha256) {
		return fmt.Errorf("%w: an EvsMoved of another source store", ErrRecordEntryRefused)
	}
	self.result.Version = boundary.Version
	return nil
}

// The record's bindings of a vault merge's two vaults, as this device reaches each store.
type RecordVaultMergeBinding struct {
	Source          RecordStreams
	SourceAuth      func() RecordAuthView
	Destination     RecordStreams
	DestinationAuth func() RecordAuthView
	// SHA-256 of the source store's Signed Genesis, which the merge's EvsMoved names.
	SourceGenesisSha256 []byte
}

// What the engine's vault merge takes of its host (NewRecordVaultMerge).
type RecordVaultMergeSeam struct {
	// This device, the merge's driver.
	SidecarId Id
	// The record's bindings of a merge's source and destination vaults: an error refuses the merge before it writes.
	// Nil binds both over evs (record_merge_evs.go), and gives the seam's SidecarId and Sign from the destination's
	// client.
	Bind func(ctx context.Context, args *StorageMergeArgs) (*RecordVaultMergeBinding, error)
	Sign EvsMovedSign
	// The record's sealed directory that this device wrote the source vault from (RecordVaultMergeArgs.SourceRecord).
	// Without it the session text that this device holds back at a cap stays behind.
	SourceRecord SidecarStore
	// The name a person knows a writer of the source's by, in what stays behind. Nil or empty gives its id.
	WriterName func(writerSidecarId Id) string
	Settings   *SidecarRecordSettings
	Merge      *RecordMergeSettings
	Clock      Clock
	Random     io.Reader
	Alarm      func(alarm *RecordAlarm)
	Log        Logger
}

// The args of seam's merge of args' two vaults.
func (self *RecordVaultMergeSeam) mergeArgs(ctx context.Context, args *StorageMergeArgs) (*RecordVaultMergeArgs, error) {
	if args == nil || args.Kind != protocol.RepoKind_REPO_KIND_VAULT {
		return nil, recordMergeRefused("only a member's vault merges; an R log keeps both or skips")
	}
	if args.Source == nil || args.Destination == nil || args.Store == nil {
		return nil, recordMergeRefused("no source, destination or store")
	}
	seam := *self
	if seam.Bind == nil {
		evs, err := recordVaultMergeEvsSeam(args)
		if err != nil {
			return nil, recordMergeRefused("the record's binding: %v", err)
		}
		seam.Bind, seam.SidecarId, seam.Sign = evs.Bind, evs.SidecarId, evs.Sign
	}
	binding, err := seam.Bind(ctx, args)
	if err != nil {
		return nil, recordMergeRefused("the record's binding: %v", err)
	}
	return &RecordVaultMergeArgs{
		MigrationId:         args.MigrationId,
		SidecarId:           seam.SidecarId,
		SourceLogId:         args.Source.RepoId(),
		Source:              binding.Source,
		SourceAuth:          binding.SourceAuth,
		SourceRecord:        seam.SourceRecord,
		DestinationLogId:    args.Destination.RepoId(),
		Destination:         binding.Destination,
		DestinationAuth:     binding.DestinationAuth,
		SourceGenesisSha256: binding.SourceGenesisSha256,
		Sign:                seam.Sign,
		LeaveBehind:         args.LeaveBehind,
		Compare:             args.Compare,
		Store:               args.Store,
		Settings:            seam.Settings,
		Merge:               seam.Merge,
		Clock:               seam.Clock,
		Random:              seam.Random,
		Alarm:               seam.Alarm,
		Log:                 seam.Log,
	}, nil
}

// The source vault's writers that args' merge entry has to name, and those whose entries stay behind whatever it names
// (RecordVaultMergeWriters), for args as the merge itself is given them.
func (self *RecordVaultMergeSeam) Writers(ctx context.Context, args *StorageMergeArgs) ([]*RecordMergeWriter, error) {
	mergeArgs, err := self.mergeArgs(ctx, args)
	if err != nil {
		return nil, err
	}
	return RecordVaultMergeWriters(ctx, mergeArgs)
}

// The engine's merge for REPO_KIND_VAULT over seam (StorageMergeFunc; the file header): a merge of another kind, an R
// log's among them, refuses, and so does one whose seam binds nothing.
func NewRecordVaultMerge(seam *RecordVaultMergeSeam) StorageMergeFunc {
	return func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		if seam == nil {
			return nil, recordMergeRefused("no record binding of the stores")
		}
		mergeArgs, err := seam.mergeArgs(ctx, args)
		if err != nil {
			return nil, err
		}
		result, err := RecordMergeVault(ctx, mergeArgs)
		if err != nil {
			return nil, err
		}
		// what this run filed into the destination's vault, and what it held already
		merged := &StorageMergeResult{Written: result.Filed, Kept: result.Held, Missing: result.Missing}
		names := []string{}
		for _, behind := range result.Behind {
			name := ""
			if seam.WriterName != nil {
				name = seam.WriterName(behind.WriterSidecarId)
			}
			if name == "" {
				name = behind.WriterSidecarId.String()
			}
			merged.Behind += behind.EntryCount
			names = append(names, name)
		}
		// entries are counted and writers named, so a writer of many entries takes one name
		slices.Sort(names)
		names = slices.Compact(names)
		merged.BehindNames = names[:min(len(names), StorageMergeBehindNameMaxCount)]
		return merged, nil
	}
}

// Registers the vault's merge over seam in the process's merges (RegisterStorageMerge), so a vault's clash offers
// merge. A host registers it only with a seam whose destination binding holds merge refs. An engine whose own registry
// holds it (StorageMergeRegistry.Register) needs no such registration.
func RegisterRecordVaultMerge(seam *RecordVaultMergeSeam) {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_VAULT, NewRecordVaultMerge(seam))
}
