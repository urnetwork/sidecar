// The record's narrow surface of evs (§11), of §7.9's and §8's verified state, and of §16.6's run file, so the
// record's M3 tasks build and test with none of them: RecordStreams stands in for EvsRepo, RecordAuthView for
// ConfigState and AclState at a pin, and RecordRunView for the run file. RECORD-M3-12 binds RecordStreams to EvsRepo
// (record_evs.go's RecordEvsStreams), TEAM's ConfigState and ACL's AclState bind RecordAuthView, and MCP-M3-04's
// Sidecar.RunTainted fills RecordRunView; sidecartest's fakes stand in until then, and each seam here has a value that
// fails closed while nothing is bound.
//
// A seam, not a second evs: what crosses it is the record's own bytes, its entries with their bodies sealed already
// and its slot rows and deposit batches as plaintext the binding seals, so nothing here encodes, seals or opens. A
// refusal is evs's, by §11.8's code (EVS-FORMAT.md). On every leg: nothing here names a connect type.
//
// What a read hands across is a blob, never bytes held to pass along (owner decision 815): each entry a read gives
// (RecordStreamEntry.Entry) and each body ReadBody fetches is a blob its reader closes once done with it
// (CloseRecordStreamVersions), and each deposit's batch is a source lent for its visit alone. A consumer that parses
// one reads it whole then (RecordStreamBytes), one at a time, but for a deposit batch past its bound, one entry alone,
// which its parse reads through its framing (record_deposit.go); nothing else does. A push hands its entries and
// bodies across as blobs too, the writer's until Append returns, so one too large to hold whole goes as it is read,
// and a deposit its batch, the depositor's until Deposit returns, a body too large to hold a view in it (owner
// decision 815).
//
// DESIGN-COMPUTE §24.5's session entries file two files of a stream (CTXH-M11-02, D-CTXH-10): the entry at e/<n>,
// body_apart set and sealed_body empty, and its sealed body alone at s/<n>, in the same push or a later one. A push
// carries such bodies beside its entries, a read lists each version's body files by path without reading them, and
// ReadBody fetches one on demand, so a reader verifies every chain from headers alone and fetches bodies only for the
// runs it opens.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No RecordStreams is bound yet: nothing was written or read (RECORD-M3-12 binds one).
	ErrRecordStreamsUnavailable = errors.New("record streams unavailable")
	// The pin is above this state's: wait until the log reaches it.
	ErrRecordAuthAhead = errors.New("record auth pin ahead of the state")
	// The pin is before what this state retains (§7.9's retain row): not judged, and held against no one.
	ErrRecordAuthNotRetained = errors.New("record auth pin not retained")
	// The pin's chain value is not this chain's at its position: a fork (§5.4's head_alarm).
	ErrRecordAuthOffChain = errors.New("record auth pin off the chain")
)

// What evs answered instead of a commit, by §11.8's code. A recordable code (1 to 63) is recorded against the push
// id, so a retry of that id gets the same refusal and never a commit (I-EVS-3); a final one (64 to 127) is not, and a
// code from 128 refuses nothing, so the same statement may go again.
type RecordStreamRefusal struct {
	Code protocol.EvsRefusalCode
	// Whether evs recorded it against the push id.
	Recorded bool
	// Whether it says that the store's holder has no room (EvsError.storeFull).
	holderFull bool
}

// Names the code and its status, nothing of the push.
func (self *RecordStreamRefusal) Error() string {
	status, _ := EvsRefusalStatus(self.Code)
	return fmt.Sprintf("record stream refused: %d %s", status, self.Code)
}

// The refusal code err carries, and false for an error that is no refusal, such as an unreachable evs.
func RecordStreamRefusalCode(err error) (protocol.EvsRefusalCode, bool) {
	var refusal *RecordStreamRefusal
	if errors.As(err, &refusal) {
		return refusal.Code, true
	}
	return protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED, false
}

// One row of a slot object: the key_index an entry names, and the row's plaintext, key || salt (RECORD.md section
// 5.2), which the binding wraps under fek_g and a reader gets back unwrapped. A row is a key, so it never reaches a
// log or an error.
type RecordSlotRow struct {
	KeyIndex uint32
	Row      []byte
}

// A slot key an ERASE names: an entry's (key_slot_id, key_index).
type RecordSlotKey struct {
	SlotId   Id
	KeyIndex uint32
}

// One entry file a push creates: RECORD.md section 5.2's stream path, which the caller builds, and the RecordEntry's
// bytes, its body sealed already and its key_slot_id and key_index naming this push's slot: a blob, a writer's in
// memory (BlobOf), or for an ingested entry past DepositByteCount in the sealed store, which Append reads before it
// returns, and a read's in its read's budget, past it in the sealed store, which its reader closes (the file header).
type RecordStreamEntry struct {
	Path  string
	Entry *Blob
}

// Closes the entries versions hold, as each reader of a stream does once done with what it read. Safe to call again.
func CloseRecordStreamVersions(versions []*RecordStreamVersion) {
	for _, version := range versions {
		if version == nil {
			continue
		}
		for _, entry := range version.Entries {
			if entry != nil && entry.Entry != nil {
				entry.Entry.Close()
			}
		}
	}
}

// The whole of an entry, a body or a batch the seam hands across, for a consumer that parses it: one buffer of its
// size, read a chunk at a time (owner decision 815).
func RecordStreamBytes(source BlobSource) ([]byte, error) {
	size := source.Size()
	if size < 0 || int64(math.MaxInt) < size {
		return nil, fmt.Errorf("record: %d bytes to read whole", size)
	}
	whole := make([]byte, size)
	reader := NewBlobReader(source)
	defer reader.Close()
	if _, err := io.ReadFull(reader, whole); err != nil {
		return nil, err
	}
	return whole, nil
}

// One body file a push creates (DESIGN-COMPUTE §24.5): s/<n>, the n of the entry at e/<n> whose body it is, in this
// push or an earlier one, and that sealed body's bytes alone, which the entry's key row opens: the writer's, read by
// Append before it returns and kept by none (owner decision 815).
type RecordStreamBody struct {
	Path string
	Body BlobSource
}

// A body file a read lists, by its path alone: a reader fetches its bytes with ReadBody when it opens the run.
type RecordStreamBodyFile struct {
	Path string
	// The file's padded size, as its push's entry version states it, read with the listing and never by fetching the
	// file: what the storage view counts of a body not yet fetched (DESIGN-COMPUTE §24.10). 0 from a binding that
	// states none.
	PaddedByteCount uint64
}

// One push to a sidecar's own stream in a record-class repo, which §11.8's refs table lets only that sidecar write,
// and only by creating paths.
type RecordStreamPush struct {
	// Drawn per push statement: a retry of this push keeps it, and a push rebuilt after a refusal draws another.
	PushId Id
	// The stream's writer, which must be the caller itself: evs refuses another's (§11.8's refs table).
	WriterSidecarId Id
	// The push's one slot object, drawn as PushId is: a retry keeps it, and a rebuilt push draws another and re-signs
	// no entry, since key_slot_id and key_index lie outside the signed header (§16.8). Zero, with no rows, for a push
	// of held bodies alone, which brings no entry to key (DESIGN-COMPUTE §24.10).
	SlotId Id
	// At most 64, in ascending key_index (§11.8's slot bound).
	SlotRows []*RecordSlotRow
	// In the push's order, each creating its path.
	Entries []*RecordStreamEntry
	// The body files the push creates, each at s/<n> (DESIGN-COMPUTE §24.5): beside its header, or in a later push of
	// the writer's, which may carry bodies alone. That one has no slot, since each body's key is in its header's.
	Bodies []*RecordStreamBody
	// §7.9's pin the push declares at least, at which readers judge the writer's right (RECORD.md section 5.5's right
	// step): a binding may declare a newer pin of the same chain, its own newest verified state's, and refuses while
	// that state is below this one, so no entry's policy_version passes the pin it is judged at.
	AuthPin *bridge.AuthPin
}

// Whether the push holds an entry, or bodies alone and then no slot.
func (self *RecordStreamPush) Carries() bool {
	return 0 < len(self.Entries) || 0 < len(self.Bodies) && len(self.SlotRows) == 0 && self.SlotId == (Id{})
}

// What a committed push answers: its ref's new version, and evs's time for it, the push time readers take, which evs
// signs and bounds where an entry's time_millis is only its writer's word (RECORD.md section 5.5's push time).
type RecordStreamCommit struct {
	Version    uint64
	TimeMillis int64
	// A deposit's commit alone: the deposit ref's consumed_through as evs answers it beside the version, the highest
	// version at or below which an ingester's CONSUME left nothing unconsumed, never falling (QD-176). A depositor
	// prunes what it keeps at or below it (record_mirror.go). 0 from a ref no CONSUME has marked, and from a
	// binding that does not state it, so nothing is pruned on it.
	ConsumedThrough uint64
}

// One ref of a log: a writer's stream, or a depositor's deposit ref.
type RecordStreamHead struct {
	SidecarId Id
	// The newest committed version, 0 before the first push.
	Version uint64
	// The stream goes on past Version with a push this device's state can't judge yet: Version is the last one before it,
	// 0 where that push is the first.
	Ahead bool
	// The ref's id (§11.6), which a checkpoint's frontier names (RECORD.md section 10.1). Zero from a binding that
	// does not state it, and then no batch is cut or judged over the stream.
	RefId Id
}

// One committed push of a stream, as a reader replays it. The binding returns only pushes whose statements verify by
// §11.8's replay (RECORD.md section 5.5's push step).
type RecordStreamVersion struct {
	Version    uint64
	PushId     Id
	TimeMillis int64
	AuthPin    *bridge.AuthPin
	SlotId     Id
	Entries    []*RecordStreamEntry
	// The body files the push created, listed by path and never read here (DESIGN-COMPUTE §24.5): ReadBody fetches one.
	Bodies []*RecordStreamBodyFile
	// C_v, the ref's chain value at this version (§11.8), which a checkpoint's frontier carries beside the version.
	// Empty from a binding that does not state it.
	Chain []byte
}

// A binding that rebuilds the body files of one fetch from one verified read of their stream: the view it answers is
// that fetch's alone, since it does not see a push made after its read (record_evs_bodies.go).
type recordBodyReadStreams interface {
	bodyReads() recordBodyReads
}

// One fetch's view of a binding, closed when the fetch ends.
type recordBodyReads interface {
	RecordStreams
	close()
}

// A slot object as it stands: its live rows in ascending key_index, an erased row gone and no index shifted (§11.6).
type RecordSlot struct {
	SlotId Id
	Rows   []*RecordSlotRow
}

// One deposit to a log's drop key: a RecordDepositBatch's bytes, which the binding seals under the deposit's one
// object key, held in a slot HPKE-wrapped to the drop key (§11.12, RECORD.md section 5.4).
type RecordStreamDeposit struct {
	// Drawn per push statement, as RecordStreamPush's.
	PushId Id
	// The deposit ref's depositor, which must be the caller itself: evs refuses another's (§11.8's refs table).
	DepositorSidecarId Id
	// The deposit's random id in its ref, drawn as PushId is.
	DepositId Id
	// The RecordDepositBatch as marshaled, read during Deposit alone and the depositor's to close after: a source,
	// never bytes, so a batch holding a body too large to hold whole goes as it is read (owner decision 815). It holds
	// its entries' keys and salts, which the binding seals.
	Batch BlobSource
	// §7.9's pin the deposit's push declares at least, at which the ingester judges the depositor (RECORD.md section
	// 5.4's right step), as RecordStreamPush's.
	AuthPin *bridge.AuthPin
}

// One unconsumed deposit, as an ingester reads its ref in version order.
type RecordStreamDepositVersion struct {
	Version    uint64
	PushId     Id
	TimeMillis int64
	AuthPin    *bridge.AuthPin
	DepositId  Id
	// Lent for its visit alone (RecordStreams.ReadDeposits): a consumer that keeps it copies it.
	Batch BlobSource
	// The slot whose one key, at index 0, opens the deposit: what an erasure names where ingest cannot take the
	// deposit first (§11.12's closure row, RECORD.md section 8's every copy).
	SlotId Id
}

// A CONSUME: deposits of one depositor's ref, ingested or refused, deleted with their slots (§11.12).
type RecordStreamConsume struct {
	PushId             Id
	DepositorSidecarId Id
	DepositIds         []Id
	// The ingester's mark (EvsPush.consumed_through, QD-176): the highest version of this deposit ref at or below
	// which its own read left no deposit unconsumed once this CONSUME commits. evs keeps the highest any CONSUME
	// carried, never past the ref's version, and a depositor learns it at its next deposit.
	ConsumedThrough uint64
}

// An ERASE push on the repo's erasure ref (§11.12): the slot keys it destroys, and its note, which the binding seals
// with the push's metadata (EvsSealedMetadata.erasure_note; QD-682), the ERASE creating nothing on the ref.
type RecordStreamErase struct {
	PushId Id
	// The erasure it belongs to (§11.12's reconcile row): one erasure may take several ERASEs, a copy found later
	// erased under the same id (RECORD.md section 8's every copy).
	ErasureId Id
	// This ERASE ends the erasure: every key of every representation it names is gone with it.
	Complete bool
	// A completion ERASE (QD-1132, QD-1137; evs_erase_completion.go): Keys name only keys an earlier ERASE of the
	// erasure destroyed, and Complete is set; it destroys nothing, and evs takes it where the newest earlier ERASE
	// naming each key is no completion, answering NOTHING_TO_ERASE otherwise.
	Completion bool
	Keys       []*RecordSlotKey
	// §11.12's note of what the keys covered, the caller's bytes of the ERASE's erasure note after its erasure id and
	// complete byte, which the binding seals under the eraser's generation and only readers open; opaque here.
	SealedNote []byte
}

// One committed ERASE, as readers and later erasers read it, its note opened.
type RecordStreamErasure struct {
	Version         uint64
	PushId          Id
	TimeMillis      int64
	EraserSidecarId Id
	ErasureId       Id
	Complete        bool
	// A completion names previously destroyed keys as evidence. It destroys no keys or entries itself.
	Completion bool
	// Nothing says that the eraser was the log's admin when it signed (evs_erase_judged.go): it hides what it names,
	// and no device goes on from it (record_hidden.go).
	Unchecked  bool
	Keys       []*RecordSlotKey
	SealedNote []byte
}

// Returns the keys this erasure destroyed. A completion only records evidence of an earlier destruction.
func (self *RecordStreamErasure) destroyedKeys() []*RecordSlotKey {
	if self.Completion {
		return nil
	}
	return self.Keys
}

// A matching completion ends its erasure. An unrelated completion changes no state.
func (self *RecordStreamErasure) completionState() (id Id, complete bool, applies bool) {
	return self.ErasureId, self.Complete, !self.Completion || self.Complete
}

// One sidecar's reach into its network's record-class repos (§11.8, §11.12), evs's part of the record. Calls carry
// this sidecar's token, so evs, never the caller, says what it may do: push its own stream at rw, deposit to its own
// deposit ref at deposit, read streams, slots and erasures at read, read deposits and CONSUME at rw, ERASE at admin,
// and a receipt-only depositor only within §11.12's receipt budget. Safe for concurrent use.
type RecordStreams interface {
	// Commits one push to this sidecar's own stream of repo. A retry with the same push id and statement answers the
	// commit it made, or the refusal recorded against it; another statement under that id is PUSH_ID_REUSED.
	Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error)
	// The repo's streams, one a writer, with their versions.
	Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error)
	// A stream's committed pushes after afterVersion, oldest first, each body file listed by path alone, each entry a
	// blob its caller closes (CloseRecordStreamVersions).
	ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error)
	// The sealed body at path, s/<n>, that version of the writer's stream created (DESIGN-COMPUTE §24.5): fetched on
	// demand, verified as ReadStream verifies an entry file, a blob its caller closes. NOT_FOUND where that version
	// created no such file, and for one a BASE has removed.
	ReadBody(ctx context.Context, repoId Id, writerSidecarId Id, version uint64, path string) (*Blob, error)
	// A slot object's live rows. NOT_FOUND for a slot the repo never held.
	ReadSlot(ctx context.Context, repoId Id, slotId Id) (*RecordSlot, error)
	// Commits one deposit to this sidecar's own deposit ref of repo, as Append does a push.
	Deposit(ctx context.Context, repoId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error)
	// The repo's deposit refs, one a depositor, with their versions.
	DepositRefs(ctx context.Context, repoId Id) ([]*RecordStreamHead, error)
	// A deposit ref's unconsumed deposits, each given to visit in version order, its batch read for that visit alone:
	// one batch at a time, never every standing batch at once (owner decision 815). An error visit answers ends the
	// read with it. opens, nil for every deposit, is asked of each just before it opens, with what its push states and
	// neither batch nor slot: one it leaves is passed over with nothing of it fetched, so a deposit that stands costs
	// a pass no read.
	ReadDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, opens func(deposit *RecordStreamDepositVersion) bool, visit func(deposit *RecordStreamDepositVersion) error) error
	// Commits a CONSUME. A deposit already gone is PATH_CONFLICT, which an ingester takes as consumed.
	Consume(ctx context.Context, repoId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error)
	// Commits an ERASE, after which no slot holds its keys. NOTHING_TO_ERASE, recorded, when it names no key a slot
	// still holds.
	Erase(ctx context.Context, repoId Id, erase *RecordStreamErase) (*RecordStreamCommit, error)
	// The repo's committed ERASEs after afterVersion of its erasure ref, oldest first.
	ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error)
	// The callback gives a hint to read again when a ref moves and can also
	// signal initial readiness (§11.10). It runs with no lock held, until unsubscribe.
	Subscribe(repoId Id, callback func(repoId Id)) (unsubscribe func())
}

// A vault merge's refs in a log (§11.12's vault row, §11.13.1's boundary row, D-EVS-82, D-RECORD-16), which a
// RecordStreams binding may hold beside the rest:
//
//	merge ref     a deposit ref used only for the merge, one a depositor and migration, ur/<sidecar_id>/merge/
//	              <migration_id>: the merge's driver deposits every source entry there in time order, each
//	              RecordDeposit keeping the source's log_id and, where the source erased the entry, its header alone
//	              with no key or salt (record_merge.go). A binding may keep it on the depositor's own device, and then
//	              no other sidecar sees it
//	merge stream  one an ingester and migration, holding what its ingest of the merge ref filed (record_ingest.go's
//	              merge ingest) and nothing else, which the merge's EvsMoved closes: a Signed EvsMoved naming the
//	              stream's head, v and C_v, by a repo admin of the log, after which it takes no push. The close
//	              carries the full keys of the writers that the log's merge entry vouches for (RecordMergeEntries),
//	              since the log holds only their hashes
//	vouch         one a repo admin, ingester and migration, ur/<sidecar_id>/merge-vouch/<migration_id>/<ingester>: an
//	              EvsMoved of the same boundary, signed by another repo admin than the one who closed the stream, so
//	              that readers go on taking it once that one administers the log no more
//
// Optional: a binding without it holds no merged history, so a vault's merge over it refuses before it writes and a
// reader reads none there. Calls carry this sidecar's token as RecordStreams' do: a merge deposit and a merge stream's
// push at rw, each to this sidecar's own alone; reads at read; a CONSUME at rw; and the close and a vouch, which each
// file an EvsMoved, at admin. A merge deposit and a push keep their outcome under their push id as RecordStreams' do. Safe
// for concurrent use.
type RecordMergeStreams interface {
	// Commits one deposit to this sidecar's merge ref of migrationId, as Deposit commits one to its deposit ref.
	MergeDeposit(ctx context.Context, repoId Id, migrationId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error)
	// This sidecar's merge refs of the repo that hold a deposit, with their versions. Another's are its own to list:
	// one driver deposits on a merge's ref, ingests it and closes, so a binding may keep it with that driver.
	MergeRefs(ctx context.Context, repoId Id) ([]*RecordMergeHead, error)
	// A merge ref's unconsumed deposits, each given to visit in version order, its batch lent for that visit alone,
	// as ReadDeposits gives a deposit ref's.
	ReadMergeDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, migrationId Id, visit func(deposit *RecordStreamDepositVersion) error) error
	// Commits a CONSUME on the depositor's merge ref of migrationId, as Consume does on a deposit ref.
	ConsumeMerge(ctx context.Context, repoId Id, migrationId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error)
	// Commits one push to this sidecar's merge stream of migrationId, as Append to its own stream. REF_MODE once the
	// stream is closed.
	AppendMerged(ctx context.Context, repoId Id, migrationId Id, push *RecordStreamPush) (*RecordStreamCommit, error)
	// Closes this sidecar's merge stream of migrationId with moved, a Signed EvsMoved (SignEvsMoved) naming the
	// stream's head, and the identity keys of the writers vouched for, each reader holding a key to its hash in the
	// merge entry. The same bytes and keys again answer as the first close did; an EvsMoved of another head, ref or
	// migration is INVALID, and a second one of the stream PATH_CONFLICT.
	CloseMerged(ctx context.Context, repoId Id, migrationId Id, moved []byte, writerKeys [][]byte) error
	// Files moved, this sidecar's own Signed EvsMoved of the boundary that closed the ingester's merge stream of
	// migrationId: the same ref, head, migration and source Genesis. Once one of this sidecar's stands, another answers
	// as the first did; one of another boundary, or of a stream that is not closed, is INVALID.
	VouchMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, moved []byte) error
	// The repo's merge streams, each with its EvsMoved once closed and those that vouch for it. An open one of another
	// sidecar's, which nobody reads, may be missing.
	MergedStreams(ctx context.Context, repoId Id) ([]*RecordMergeHead, error)
	// A merge stream's verified committed pushes after afterVersion, oldest first, with no skipped versions. Each
	// version gives its verified chain, and each entry is a blob the caller closes (CloseRecordStreamVersions).
	ReadMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, afterVersion uint64) ([]*RecordStreamVersion, error)
}

// What a binding knows of the versions its logs lost under a statement a repo admin signed: a site loss's re-seed, or the
// import of an older export (§11.13's re-seed row, §11.13.1's older row). A reader goes on with a log that came back
// shorter only by these (record_reader_loss.go).
type RecordLosses interface {
	// The losses of the repo's refs that this device took, each once: what its evs pins fell by. Asked at each sync, so
	// it makes no request.
	StreamLosses(ctx context.Context, repoId Id) ([]*RecordStreamLoss, error)
	// The ref of a stream this device has read, false where the stream's id does not tell it.
	StreamRefId(ctx context.Context, repoId Id, streamId Id) (Id, bool, error)
	// What the statements evs keeps now say of streams' refs, whether or not this device had read past the cut, each
	// verified as a loss's is. Asked for a gap nothing else explains, so it may make requests.
	StreamCuts(ctx context.Context, repoId Id, refIds []Id) ([]*RecordStreamLoss, error)
}

// RecordStreams that say what their logs lost. Optional: over a binding without it a stream below what was read is one
// wound back, whatever evs says of it.
type RecordLossStreams interface {
	RecordStreams
	RecordLosses
}

// The end one loss left a ref at.
type RecordStreamLoss struct {
	RefId Id
	// The recovery's or the import's id, which tells one loss of a ref from another.
	IncidentId []byte
	// The last version left, 0 for a ref the store came back without, and C_v there, empty from a binding that no longer
	// knows it.
	Version uint64
	Chain   []byte
}

// One merge ref or merge stream of a log (RecordMergeStreams).
type RecordMergeHead struct {
	// A merge ref's depositor, or a merge stream's ingester.
	SidecarId   Id
	MigrationId Id
	// The newest committed version, 0 before the first.
	Version uint64
	// This device's state can't judge the merge stream yet: neither its close nor its MigrationId is known, and a caller
	// that needs every merge stream waits.
	Ahead bool
	// C_v at Version, which an EvsMoved names; empty from a binding that does not state it.
	Chain []byte
	// The ref's id (§11.6), which an EvsMoved names; zero from a binding that does not state it.
	RefId Id
	// A merge stream's Signed EvsMoved, byte for byte, once closed; nil while it is open, and for a merge ref.
	Moved []byte
	// The identity keys its close carried, in its order. None counts by itself (record_merge_vouched.go).
	WriterKeys [][]byte
	// The Signed EvsMoved of each sidecar that vouches for a closed merge stream (VouchMerged), byte for byte and in the
	// order of their sidecars, each still to be verified; none for a merge ref.
	Vouches [][]byte
}

// Refuses heads where one can't be judged yet, for a caller that needs every merge stream.
func recordMergesJudged(heads []*RecordMergeHead) error {
	for _, head := range heads {
		if head.Ahead {
			return fmt.Errorf("%w: a merge stream of sidecar %s", ErrRecordAuthAhead, head.SidecarId)
		}
	}
	return nil
}

// The label RecordMergeStreamId digests under, a format value of this device's own.
const recordMergeStreamIdLabel = "urnetwork-sidecar-v1/record-merge-stream\x00"

// The stream id a reader holds a merge stream's copies under (RecordEntryCopy.StreamSidecarId): the first 16 bytes of
// a digest of its ingester and migration, which is no sidecar's id, so a merged copy is never taken for one its
// ingester filed in its own stream.
func RecordMergeStreamId(ingesterSidecarId Id, migrationId Id) Id {
	digest := sha256.New()
	digest.Write([]byte(recordMergeStreamIdLabel))
	digest.Write(ingesterSidecarId[:])
	digest.Write(migrationId[:])
	return Id(digest.Sum(nil)[:16])
}

// The streams a sidecar holds until RECORD-M3-12 binds EvsRepo: every call refuses with ErrRecordStreamsUnavailable,
// and a subscription never fires, so nothing reads as written, deposited, consumed or erased.
type RecordStreamsUnavailable struct{}

// Refuses.
func (self RecordStreamsUnavailable) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) ReadSlot(ctx context.Context, repoId Id, slotId Id) (*RecordSlot, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) ReadBody(ctx context.Context, repoId Id, writerSidecarId Id, version uint64, path string) (*Blob, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) Deposit(ctx context.Context, repoId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) DepositRefs(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) ReadDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, opens func(deposit *RecordStreamDepositVersion) bool, visit func(deposit *RecordStreamDepositVersion) error) error {
	return ErrRecordStreamsUnavailable
}

// Refuses: no deposit may read as consumed here.
func (self RecordStreamsUnavailable) Consume(ctx context.Context, repoId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses: an erasure must not read as done here.
func (self RecordStreamsUnavailable) Erase(ctx context.Context, repoId Id, erase *RecordStreamErase) (*RecordStreamCommit, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Refuses.
func (self RecordStreamsUnavailable) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	return nil, ErrRecordStreamsUnavailable
}

// Never fires.
func (self RecordStreamsUnavailable) Subscribe(repoId Id, callback func(repoId Id)) func() {
	return func() {}
}

// The logs a network holds, as RECORD.md section 4.2 routes by them.
type RecordLogIds struct {
	// A team network. A personal network routes every kind to the vault.
	Team bool
	// The team record and the team directory: nil while either does not exist, and in a personal network.
	TeamRecordId *Id
	DirectoryId  *Id
	// The network's `record` repos, RECORD.md section 6.5's other ledgers: each with no owner, as the team record has
	// none.
	LedgerIds []Id
	// Per-run cost totals go to the team record as well as the vault (RECORD.md section 6.3's row 28): the Team's
	// ServiceSettings.record_cost, on unless its head turns it off (owner decision 302), as ConfigTeamSettings.RecordCost
	// reads it. False keeps cost entries in the vault alone, as they stay wherever the head cannot be opened.
	TeamCost bool
}

// What the record reads of §7.9's and §8's verified state at one pin (§16.8's matrix, §8.5's kinds and consent): who
// may read, write or deposit each log, who signs as whom, and which logs a network holds. RECORD.md section 4.2's
// routing and section 6.3's columns are the record's own, over these answers. A verdict at a past position, a
// deposit's or a push's own pin, comes from At, never from this state's tip (RECORD.md sections 5.4 and 5.5).
//
// Answers never change for one view, and a view is safe for concurrent use.
type RecordAuthView interface {
	// (n, A_n).
	Pin() *bridge.AuthPin
	// The state at an earlier pin on this chain: ErrRecordAuthAhead, ErrRecordAuthNotRetained or
	// ErrRecordAuthOffChain otherwise.
	At(pin *bridge.AuthPin) (RecordAuthView, error)
	// The state at an earlier position of this chain by its version alone: where an ingested entry's
	// policy_version places its writer, which no chain value accompanies (RECORD.md section 5.5's right step).
	// ErrRecordAuthAhead or ErrRecordAuthNotRetained otherwise.
	AtPosition(version uint64) (RecordAuthView, error)
	// The time_ms of the first log entry after position after, up to this state, that ended the sidecar's right
	// to write or deposit in repo; false when none did. An ingester holds a deposit declared at an earlier pin to
	// it (RECORD.md section 5.4's right step). An error where this state no longer tells one of those positions: no
	// answer, neither ended nor held.
	RightEnded(repoId Id, sidecarId Id, after uint64) (int64, bool, error)
	// The identity key the log admits for a sidecar, nil for none. A revoked sidecar keeps it, for what it signed
	// while admitted.
	IdentityKey(sidecarId Id) []byte
	// The member an untagged sidecar belongs to; false for a tagged one or one the state does not admit.
	Member(sidecarId Id) (Id, bool)
	// A tagged sidecar's sponsor; false once it has none (§7.10).
	Sponsor(sidecarId Id) (Id, bool)
	// Whether the sidecar is a consented device of the repo's owner (§8.5): ACL's one predicate, never re-derived.
	Consented(repoId Id, sidecarId Id) bool
	// Whether the sidecar reads the repo (§8.6).
	Reads(repoId Id, sidecarId Id) bool
	// Whether it writes a stream of its own there: §16.8's matrix's writers, read_only devices and parked ones never.
	Writes(repoId Id, sidecarId Id) bool
	// Whether it is a device of an admin of the repo (§8.6): who signs a log's retention, its log_settings and its
	// erasures (RECORD.md section 6.3's writer column).
	Admins(repoId Id, sidecarId Id) bool
	// Whether it deposits there.
	Deposits(repoId Id, sidecarId Id) bool
	// Whether its deposits there are read receipts alone: a reader of an owner-bound repo that is not its writer
	// (§8.5, §11.12), whose other kinds an ingester consumes unrecorded (RECORD.md section 5.4's class step).
	ReceiptOnly(repoId Id, sidecarId Id) bool
	// The since_n of a compromise revocation of the sidecar (§7.10), false for none: nothing it filed at or after
	// that position stands.
	CompromisedSince(sidecarId Id) (uint64, bool)
	// The network's logs.
	Logs() *RecordLogIds
	// A member's vault: its live vault repo whose RepoCreate has the lowest log position
	// (plan-RECORD-small-readings#3); false while it has none.
	Vault(memberId Id) (Id, bool)
}

// One answer of a state's rows about a position it keeps no state for (record_auth_past.go).
type recordPastAnswer int

const (
	recordPastUnknown recordPastAnswer = iota
	recordPastNo
	recordPastYes
)

// The answer as a word: no, yes or unknown.
func (self recordPastAnswer) String() string {
	switch self {
	case recordPastNo:
		return "no"
	case recordPastYes:
		return "yes"
	}
	return "unknown"
}

// What the rows say a sidecar held in a vault at a past position.
type recordPastRight struct {
	writes   recordPastAnswer
	deposits recordPastAnswer
	receipts recordPastAnswer
}

// Whether the rows say it held no right of any kind.
func (self recordPastRight) none() bool {
	return self.writes == recordPastNo && self.deposits == recordPastNo && self.receipts == recordPastNo
}

// It held no right of any kind.
func recordPastNone() recordPastRight {
	return recordPastRight{writes: recordPastNo, deposits: recordPastNo, receipts: recordPastNo}
}

// A state that can say what its rows hold of a position it keeps no state for. The config log's does; a stand-in that
// does not leaves such a position unjudged, as before.
type recordPastRights interface {
	vaultRightAt(logId Id, sidecarId Id, position uint64) recordPastRight
	// ownVault says whether logId is the vault of sidecarId's member now, which that member's devices alone write
	// programs, keys and membership into (RECORD.md section 6.3). It is no question of a position.
	ownVault(logId Id, sidecarId Id) recordPastAnswer
}

// A member's device whose revocation the state's rows hold.
type recordRemovedDevice struct {
	sidecarId Id
	// its revocation's position, and its reason as the statement gives it
	revokedAt uint64
	reason    uint32
}

// A state that can list what a member's devices were. The config log's does; with a stand-in that does not, no device
// says what it judged of a removed one (record_judged_word.go).
type recordRemovedDevices interface {
	// memberId's own removed devices, in the order of their revocations.
	removedDevices(memberId Id) []*recordRemovedDevice
	// where the device was admitted, and that entry's time in Unix milliseconds
	deviceAdmitted(sidecarId Id) (uint64, int64)
}

// A state that holds the merge entries of §7.9's hosted designation (config_hosted_merge.go): which device gave a store
// over, in which merge, and the writers of its sessions it vouches for. The config log's does. Over one that does not,
// nobody vouches for a writer, and a merge stream's signer is judged as of now.
type RecordMergeEntries interface {
	// The merge entry of the store with this Genesis, by the SHA-256 of its Signed Genesis; false for none.
	HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool)
}

// The state a sidecar reads until TEAM's and ACL's states bind RecordAuthView: no pin, no key, no right and no log,
// so every check that asks it refuses.
type RecordAuthUnavailable struct{}

// None.
func (self RecordAuthUnavailable) Pin() *bridge.AuthPin {
	return nil
}

// Ahead of every pin, so a caller waits rather than judges.
func (self RecordAuthUnavailable) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	return nil, ErrRecordAuthAhead
}

// Ahead of every position.
func (self RecordAuthUnavailable) AtPosition(version uint64) (RecordAuthView, error) {
	return nil, ErrRecordAuthAhead
}

// Ahead of every position, so a deposit waits.
func (self RecordAuthUnavailable) RightEnded(repoId Id, sidecarId Id, after uint64) (int64, bool, error) {
	return 0, false, ErrRecordAuthAhead
}

// None.
func (self RecordAuthUnavailable) IdentityKey(sidecarId Id) []byte {
	return nil
}

// None.
func (self RecordAuthUnavailable) Member(sidecarId Id) (Id, bool) {
	return Id{}, false
}

// None.
func (self RecordAuthUnavailable) Sponsor(sidecarId Id) (Id, bool) {
	return Id{}, false
}

// Never.
func (self RecordAuthUnavailable) Consented(repoId Id, sidecarId Id) bool {
	return false
}

// Never.
func (self RecordAuthUnavailable) Reads(repoId Id, sidecarId Id) bool {
	return false
}

// Never.
func (self RecordAuthUnavailable) Writes(repoId Id, sidecarId Id) bool {
	return false
}

// Never.
func (self RecordAuthUnavailable) Admins(repoId Id, sidecarId Id) bool {
	return false
}

// Never.
func (self RecordAuthUnavailable) Deposits(repoId Id, sidecarId Id) bool {
	return false
}

// Always, so a depositor it judges files nothing but receipts.
func (self RecordAuthUnavailable) ReceiptOnly(repoId Id, sidecarId Id) bool {
	return true
}

// Compromised from the first position, so nothing anyone filed stands on this state.
func (self RecordAuthUnavailable) CompromisedSince(sidecarId Id) (uint64, bool) {
	return 0, true
}

// A personal network with no team logs.
func (self RecordAuthUnavailable) Logs() *RecordLogIds {
	return &RecordLogIds{}
}

// None.
func (self RecordAuthUnavailable) Vault(memberId Id) (Id, bool) {
	return Id{}, false
}

// §16.6's run file as the record reads it at sealing: whether a run is tainted (RECORD.md section 5.3's tainted row).
// MCP-M3-04's Sidecar.RunTainted fills it. Safe for concurrent use.
type RecordRunView interface {
	// Whether the run is tainted now: true for a run with no readable run file, and on any error reading one, so the
	// answer fails closed (D-MCP-16). A run's taint never clears.
	RunTainted(runId Id) bool
}

// The run view until MCP-M3-04 fills it: no run file is readable, so every run reads tainted.
type RecordRunViewMissing struct{}

// Always tainted.
func (self RecordRunViewMissing) RunTainted(runId Id) bool {
	return true
}
