// §23.5's fake of evs's record-class refs behind sidecar.RecordStreams: one world of repos, which each sidecar of a
// test reaches through For, carrying the scope Grant gave it. It keeps §11.8's refs table and §11.12 rather than
// echoing what it is given:
//
//   - a stream takes pushes from its own sidecar alone, at rw, 409 REF_MODE otherwise, and only creates paths: a path
//     that stands is 409 PATH_CONFLICT, as evs's creates-only rule answers (5c's change shape), and a push naming a
//     path twice is INVALID;
//   - a deposit goes only to its depositor's own ref, at deposit, 409 REF_MODE otherwise, creating its id, 409
//     PATH_CONFLICT for an id that stands, and a receipt-only depositor's stays within §11.12's 4 KiB and 256 a UTC
//     day per repo, else 429 RESOURCE_EXHAUSTED (evs answers the size cap 403 QUOTA_LIMIT);
//   - reads of streams, slots, deposits and erasures take read, a CONSUME takes rw, and an ERASE takes admin, each
//     else 403 SCOPE, as evs's routes do: any reader opens a deposit, since the drop key derives from RK_g;
//   - a CONSUME removes the deposits that stand and leaves out those gone, as EvsRepo.Consume reads first, and one
//     naming none that stands is 409 PATH_CONFLICT;
//   - an ERASE takes its keys out of their slots, so a slot read returns no erased row, and one naming no key a slot
//     still holds is 409 NOTHING_TO_ERASE, recorded;
//   - a push id keeps its outcome: a retry of the same statement answers the commit it made, or the refusal recorded
//     against it, so slot ids hold across a retry, and another statement under that id is 409 PUSH_ID_REUSED;
//   - a repo's gate closes on demand, refusing pushes and deposits 412 GATE_CLOSED, recorded, until it opens;
//   - every mutating step passes record_streams.<step>.before and .after around its commit, keyed by the repo, and
//     every time is the injected clock's;
//   - every commit raises the repo's push sequence (§11.10's sequence row) and keeps the value beside its ref, as
//     {evsh_<repo_id>} does for GET .../refs?moved_after (§11.9); RestartSequence models its loss, after which the
//     sequence starts above every earlier value and no ref holds one, so a listing answers every ref;
//   - a stream has a ref id and each of its versions a chain value C_v (§11.8), which a checkpoint's frontier names
//     (RECORD.md section 10.1): the ref id is this fake's own digest of the repo and the writer, standing in for
//     §11.6's keyed one, and C_v is EvsChainNext over this fake's statement digests;
//   - RemoveStreamEntries takes entry files out of a stream as a committed BASE does (§11.8), leaving its versions;
//   - a push's body files (DESIGN-COMPUTE §24.5's s/<n>) are created as its entry files are, creates only, and a read
//     lists each version's by path alone, their bytes coming only from ReadBody, so a reader that never calls it
//     never holds a body; BodyReadCount counts what ReadBody gave;
//   - a vault merge's refs (sidecar.RecordMergeStreams; D-RECORD-16): a merge ref, ur/<sidecar_id>/merge/
//     <migration_id>, takes deposits from its own sidecar alone at rw, as a deposit ref takes them at deposit, and a
//     CONSUME at rw; a merge stream takes pushes from its own sidecar alone at rw, as a stream does, until its close,
//     REF_MODE after; the close, at admin, takes a Signed EvsMoved of the stream's head, its repo, ref id, v, C_v and
//     migration the stream's and its signer the closing sidecar, INVALID otherwise, its signature left to readers as
//     every statement's is; the same EvsMoved with the same keys again answers as the first did, another
//     PATH_CONFLICT. A vouch, at admin, takes a sidecar's own EvsMoved of the boundary that closed another's stream,
//     INVALID otherwise, and keeps its first.
//
// It holds no format code: entries, slot rows, batches and notes are the caller's bytes, kept and returned as they
// came, and nothing is sealed, tokenized or verified. A deposit's slot holds one key at index 0 with no bytes, which an
// ERASE takes as any key and a CONSUME deletes with its deposit; a deposit whose key an ERASE took still reads, where
// evs's would no longer open. What it does not keep: the pins a push declares, beyond GATE_CLOSED on demand;
// statements and their replay; segments and padding; the storage limit and DIRECTORY_FULL; BASE's own statements,
// beyond RemoveStreamEntries' effect on a stream; and drop keys.
//
// Safe for concurrent use. Barriers and subscribers run with no lock held.

package sidecartest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a sidecar's token lets it do on one repo (§7.8), as a test grants it.
type RecordStreamsScope struct {
	// Read the repo's streams, slots and erasures.
	Read bool
	// rw: push its own stream, read deposits and CONSUME them.
	Write   bool
	Deposit bool
	// Its deposits are read receipts, within §11.12's budget.
	ReceiptOnly bool
	// ERASE.
	Admin bool
}

type FakeRecordStreamsSettings struct {
	// §11.12: a receipt-only depositor's deposit is at most this many bytes, else 429: 8 KiB, evsservice's bound under
	// the double signature (owner decision 821). The fake measures the batch as given, which is under its sealed size.
	ReceiptByteCount int
	// §11.12: and at most this many a UTC day per repo, else 429.
	ReceiptDayCount int
	// §11.8's slot bound: rows a push's slot object holds.
	SlotRowCount int
	// Told each rule a caller broke that evs answers with no refusal of its own, as it happens. nil: Violations
	// alone holds them.
	Report func(violation string)
}

func DefaultFakeRecordStreamsSettings() *FakeRecordStreamsSettings {
	return &FakeRecordStreamsSettings{
		ReceiptByteCount: 8 * 1024,
		ReceiptDayCount:  256,
		SlotRowCount:     64,
	}
}

// The world: every repo's refs, slots, erasures and scopes.
type FakeRecordStreams struct {
	clock    Clock
	barriers *BarrierDriver
	settings *FakeRecordStreamsSettings

	stateLock   sync.Mutex
	repos       map[sidecar.Id]*fakeRecordRepo
	subscribers map[sidecar.Id]map[uint64]func(repoId sidecar.Id)
	nextSubId   uint64
	violations  []string
	// ReadBody calls that gave a body, by the sidecar that asked
	sidecarBodyReads map[sidecar.Id]int
}

// One repo's state.
type fakeRecordRepo struct {
	scopes     map[sidecar.Id]RecordStreamsScope
	gateClosed bool
	streams    map[sidecar.Id]*fakeRecordStream
	deposits   map[sidecar.Id]*fakeRecordDepositRef
	slots      map[sidecar.Id]map[uint32][]byte
	erasures   []*sidecar.RecordStreamErasure
	// what each push id came to, for its retries
	outcomes map[sidecar.Id]*fakeRecordOutcome
	// a receipt-only depositor's deposits by UTC day
	receiptCounts map[fakeRecordReceiptDay]int
	// the push sequence, the value it restarted at, and what each ref's last commit raised it to
	sequence     uint64
	restartedAt  uint64
	refSequences map[FakeRecordRef]uint64
	// a vault merge's merge refs and merge streams, by their sidecar and migration
	mergeRefs    map[fakeRecordMergeKey]*fakeRecordDepositRef
	mergeStreams map[fakeRecordMergeKey]*fakeRecordMergeStream
}

// One merge ref's depositor or merge stream's ingester, and its migration.
type fakeRecordMergeKey struct {
	sidecarId   sidecar.Id
	migrationId sidecar.Id
}

// A merge stream: a stream, the Signed EvsMoved that closed it, nil while it is open, and that of each sidecar that
// vouches for it.
type fakeRecordMergeStream struct {
	stream *fakeRecordStream
	moved  []byte
	// the keys its close carried
	writerKeys [][]byte
	// the EvsMoved of each sidecar that vouches for it
	sidecarIdVouches map[sidecar.Id][]byte
}

// Whether moved is a Signed EvsMoved by signerId of repoId and migrationId that names the stream's head, its signature
// unchecked, and the body it signs.
func (self *fakeRecordMergeStream) movedBody(moved []byte, signerId sidecar.Id, repoId sidecar.Id, migrationId sidecar.Id) (*protocol.EvsMoved, bool) {
	signed := &bridge.Signed{}
	body := &protocol.EvsMoved{}
	if proto.Unmarshal(moved, signed) != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_EVS_MOVED) ||
		!bytes.Equal(signed.GetSignerId(), signerId[:]) || proto.Unmarshal(signed.GetBody(), body) != nil {
		return nil, false
	}
	stream := self.stream
	return body, bytes.Equal(body.GetRepoId(), repoId[:]) && bytes.Equal(body.GetRefId(), stream.refId[:]) &&
		body.GetVersion() == stream.version && bytes.Equal(body.GetChain(), stream.chain[:]) &&
		bytes.Equal(body.GetMigrationId(), migrationId[:])
}

// The value a repo's push sequence starts at, as a master's clock in µs × 1,000 would be (§11.10's sequence row): a
// fake's, far above any count a test reaches.
const fakeRecordSequenceStart = uint64(1_000_000_000)

// One ref of a repo, as the push sequence names it.
type FakeRecordRef struct {
	Kind FakeRecordRefKind
	// A stream's writer or a deposit ref's depositor; zero for the erasure ref and a named ref.
	SidecarId sidecar.Id
	// A ref outside the record's, such as the directory's cards ref.
	Name string
}

type FakeRecordRefKind int

const (
	FakeRecordRefStream FakeRecordRefKind = iota + 1
	FakeRecordRefDeposit
	FakeRecordRefErasure
	FakeRecordRefNamed
	// a merge ref and a merge stream, each by its sidecar and, in Name, its migration's id
	FakeRecordRefMergeDeposit
	FakeRecordRefMergeStream
	// a vouch for a merge stream, by its signer and, in Name, the migration's id and the ingester's
	FakeRecordRefMergeVouch
)

// A repo's push sequence as GET .../refs reads it.
type FakeRecordSequence struct {
	Sequence uint64
	// Values below this predate the sequence's last restart.
	RestartedAt uint64
	// What each ref's last commit raised the sequence to; a ref the cache lost is absent.
	Refs map[FakeRecordRef]uint64
}

// Raises the sequence for a commit of ref and keeps the value beside it.
func (self *fakeRecordRepo) raiseWithLock(ref FakeRecordRef) uint64 {
	self.sequence += 1
	self.refSequences[ref] = self.sequence
	return self.sequence
}

// A writer's stream.
type fakeRecordStream struct {
	version  uint64
	paths    map[string]bool
	versions []*sidecar.RecordStreamVersion
	refId    sidecar.Id
	chain    [sha256.Size]byte
	// each body file's bytes by version and path, which only ReadBody gives
	versionPathBodies map[uint64]map[string][]byte
}

// A stream's ref id here: the first 16 bytes of a digest of the repo and the writer. evs's is §11.6's HMAC under
// K_ref, which this fake holds no key for; a frontier only needs it stable and distinct.
func FakeRecordStreamRefId(repoId sidecar.Id, writerSidecarId sidecar.Id) sidecar.Id {
	digest := fakeRecordStatement([]byte("stream ref"), repoId[:], writerSidecarId[:])
	return sidecar.Id(digest[:16])
}

// A merge stream's ref id here, as FakeRecordStreamRefId's: a digest of the repo, the ingester and the migration.
func FakeRecordMergeRefId(repoId sidecar.Id, ingesterSidecarId sidecar.Id, migrationId sidecar.Id) sidecar.Id {
	digest := fakeRecordStatement([]byte("merge stream ref"), repoId[:], ingesterSidecarId[:], migrationId[:])
	return sidecar.Id(digest[:16])
}

// A depositor's deposit ref: its unconsumed deposits in version order, and every id it ever created.
type fakeRecordDepositRef struct {
	version    uint64
	deposits   []*sidecar.RecordStreamDepositVersion
	depositIds map[sidecar.Id]bool
	// the highest mark a CONSUME carried, never falling and never past the version it was consumed at (QD-176)
	consumedThrough uint64
}

// One push id's outcome and the statement it answered.
type fakeRecordOutcome struct {
	statement [sha256.Size]byte
	commit    *sidecar.RecordStreamCommit
	refusal   *sidecar.RecordStreamRefusal
}

type fakeRecordReceiptDay struct {
	depositorId sidecar.Id
	day         string
}

// clock and settings may be nil, for a fresh clock and the defaults. barriers may be nil outside a schedule.
func NewFakeRecordStreams(clock Clock, barriers *BarrierDriver, settings *FakeRecordStreamsSettings) *FakeRecordStreams {
	if clock == nil {
		clock = NewFakeClock(DefaultClockStart())
	}
	if settings == nil {
		settings = DefaultFakeRecordStreamsSettings()
	}
	return &FakeRecordStreams{
		clock:       clock,
		barriers:    barriers,
		settings:    settings,
		repos:       map[sidecar.Id]*fakeRecordRepo{},
		subscribers: map[sidecar.Id]map[uint64]func(repoId sidecar.Id){},

		sidecarBodyReads: map[sidecar.Id]int{},
	}
}

// How many bodies ReadBody gave sidecarId: what a test that fetches no body holds at 0.
func (self *FakeRecordStreams) BodyReadCount(sidecarId sidecar.Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sidecarBodyReads[sidecarId]
}

// A fresh record-class repo, its refs empty and no scope granted.
func (self *FakeRecordStreams) NewRepo(ctx context.Context) (sidecar.Id, error) {
	repoId := sidecar.NewId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repos[repoId] = &fakeRecordRepo{
		scopes:        map[sidecar.Id]RecordStreamsScope{},
		streams:       map[sidecar.Id]*fakeRecordStream{},
		deposits:      map[sidecar.Id]*fakeRecordDepositRef{},
		slots:         map[sidecar.Id]map[uint32][]byte{},
		outcomes:      map[sidecar.Id]*fakeRecordOutcome{},
		receiptCounts: map[fakeRecordReceiptDay]int{},
		sequence:      fakeRecordSequenceStart,
		restartedAt:   fakeRecordSequenceStart,
		refSequences:  map[FakeRecordRef]uint64{},
		mergeRefs:     map[fakeRecordMergeKey]*fakeRecordDepositRef{},
		mergeStreams:  map[fakeRecordMergeKey]*fakeRecordMergeStream{},
	}
	return repoId, nil
}

// The repo's push sequence and each ref's last raise.
func (self *FakeRecordStreams) PushSequence(repoId sidecar.Id) (*FakeRecordSequence, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo, ok := self.repos[repoId]
	if !ok {
		return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	}
	refs := map[FakeRecordRef]uint64{}
	for ref, sequence := range repo.refSequences {
		refs[ref] = sequence
	}
	return &FakeRecordSequence{Sequence: repo.sequence, RestartedAt: repo.restartedAt, Refs: refs}, nil
}

// Raises the repo's push sequence for a commit of a ref this fake does not hold, such as the directory's cards ref,
// calling subscribers with no lock held. 0 for a repo it does not hold.
func (self *FakeRecordStreams) RaiseSequence(repoId sidecar.Id, name string) uint64 {
	var raised uint64
	var callbacks []func(repoId sidecar.Id)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		repo, ok := self.repos[repoId]
		if !ok {
			return
		}
		raised = repo.raiseWithLock(FakeRecordRef{Kind: FakeRecordRefNamed, Name: name})
		callbacks = self.subscribersWithLock(repoId)
	}()
	for _, callback := range callbacks {
		callback(repoId)
	}
	return raised
}

// Loses the repo's push sequence and every ref's raise, as a Redis loss would (§11.10's loss row): the sequence
// restarts above every earlier value, and until each ref commits again a listing answers every ref.
func (self *FakeRecordStreams) RestartSequence(repoId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if repo, ok := self.repos[repoId]; ok {
		repo.sequence += fakeRecordSequenceStart
		repo.restartedAt = repo.sequence
		repo.refSequences = map[FakeRecordRef]uint64{}
	}
}

// Sets what sidecarId's token lets it do on repoId, as the access log and §7.8's exchange would.
func (self *FakeRecordStreams) Grant(repoId sidecar.Id, sidecarId sidecar.Id, scope RecordStreamsScope) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo, ok := self.repos[repoId]
	if !ok {
		return fmt.Errorf("no repo %s", repoId)
	}
	repo.scopes[sidecarId] = scope
	return nil
}

// Closes or opens the repo's gate, as an authorization change evs holds and a push's pin predates would (§10.6).
func (self *FakeRecordStreams) SetGateClosed(repoId sidecar.Id, closed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if repo, ok := self.repos[repoId]; ok {
		repo.gateClosed = closed
	}
}

// Takes the entry files at paths out of writerSidecarId's stream, as a committed BASE does at expiry (§11.8): the
// versions that created them stay, with their statements' chain values, and hold those entries no longer. A reader
// arriving later finds the pushes and not the files.
func (self *FakeRecordStreams) RemoveStreamEntries(repoId sidecar.Id, writerSidecarId sidecar.Id, paths []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo := self.repos[repoId]
	if repo == nil || repo.streams[writerSidecarId] == nil {
		return
	}
	stream := repo.streams[writerSidecarId]
	for _, version := range stream.versions {
		version.Entries = slices.DeleteFunc(version.Entries, func(entry *sidecar.RecordStreamEntry) bool {
			return slices.Contains(paths, entry.Path)
		})
		version.Bodies = slices.DeleteFunc(version.Bodies, func(body *sidecar.RecordStreamBodyFile) bool {
			if slices.Contains(paths, body.Path) {
				delete(stream.versionPathBodies[version.Version], body.Path)
				return true
			}
			return false
		})
	}
}

// A site loss and the repo placed afresh once its network's log resumed (§19.10): every stream, deposit ref, slot,
// erasure and push outcome of the repo is gone, its refs start again from version 0 with no consumed_through, and its
// scopes stand, since the resumed log admits who it did. What comes back is what devices upload again: a mirror's
// re-seed, which this fake does not model, and a depositor's kept deposits (D-MCP-10).
func (self *FakeRecordStreams) LoseSite(repoId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo := self.repos[repoId]
	if repo == nil {
		return
	}
	repo.streams = map[sidecar.Id]*fakeRecordStream{}
	repo.deposits = map[sidecar.Id]*fakeRecordDepositRef{}
	repo.mergeRefs = map[fakeRecordMergeKey]*fakeRecordDepositRef{}
	repo.mergeStreams = map[fakeRecordMergeKey]*fakeRecordMergeStream{}
	repo.slots = map[sidecar.Id]map[uint32][]byte{}
	repo.erasures = nil
	repo.outcomes = map[sidecar.Id]*fakeRecordOutcome{}
	repo.receiptCounts = map[fakeRecordReceiptDay]int{}
	repo.gateClosed = false
	// the push sequence restarts above every earlier value, with no ref holding one
	repo.sequence += fakeRecordSequenceStart
	repo.restartedAt = repo.sequence
	repo.refSequences = map[FakeRecordRef]uint64{}
}

// Moves the clock, when it is a FakeClock.
func (self *FakeRecordStreams) Advance(duration time.Duration) {
	if clock, ok := self.clock.(*FakeClock); ok {
		clock.Advance(duration)
	}
}

// What sidecarId reaches, carrying its scope.
func (self *FakeRecordStreams) For(sidecarId sidecar.Id) sidecar.RecordStreams {
	return &fakeRecordStreamsClient{world: self, sidecarId: sidecarId}
}

// Each rule a caller broke that evs answers with no refusal of its own, such as a slot id another push holds.
func (self *FakeRecordStreams) Violations() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.violations)
}

func (self *FakeRecordStreams) violateWithLock(violation string) {
	self.violations = append(self.violations, violation)
	if self.settings.Report != nil {
		self.settings.Report(violation)
	}
}

// The barrier at a step, when a schedule runs.
func (self *FakeRecordStreams) hit(name string, repoId sidecar.Id) {
	if self.barriers != nil {
		self.barriers.Hit(name, hex.EncodeToString(repoId[:]))
	}
}

// The repo's subscribers, to call once the lock is gone.
func (self *FakeRecordStreams) subscribersWithLock(repoId sidecar.Id) []func(repoId sidecar.Id) {
	callbacks := []func(repoId sidecar.Id){}
	for _, callback := range self.subscribers[repoId] {
		callbacks = append(callbacks, callback)
	}
	return callbacks
}

// A refusal by code, recorded when the code is recordable.
func fakeRecordRefusal(code protocol.EvsRefusalCode) *sidecar.RecordStreamRefusal {
	return &sidecar.RecordStreamRefusal{Code: code, Recorded: sidecar.EvsRefusalRecordable(code)}
}

// A read's refusal, which no push id records.
func fakeRecordReadRefusal(code protocol.EvsRefusalCode) *sidecar.RecordStreamRefusal {
	return &sidecar.RecordStreamRefusal{Code: code}
}

// A digest of a statement's parts, each length-prefixed, so a retry is told from another statement under its id.
func fakeRecordStatement(parts ...[]byte) [sha256.Size]byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		hash.Write(part)
	}
	var statement [sha256.Size]byte
	hash.Sum(statement[:0])
	return statement
}

// A pin's bytes for a statement digest.
func fakeRecordPinBytes(pin *bridge.AuthPin) []byte {
	return append(binary.BigEndian.AppendUint64(nil, pin.GetVersion()), pin.GetChain()...)
}

// A pin's copy.
func fakeRecordClonePin(pin *bridge.AuthPin) *bridge.AuthPin {
	if pin == nil {
		return nil
	}
	return &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())}
}

// The answer a push id already holds for statement, or nil when it holds none.
func (self *fakeRecordRepo) retryAnswerWithLock(pushId sidecar.Id, statement [sha256.Size]byte) (*sidecar.RecordStreamCommit, error, bool) {
	outcome, ok := self.outcomes[pushId]
	if !ok {
		return nil, nil, false
	}
	if outcome.statement != statement {
		return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED), true
	}
	if outcome.refusal != nil {
		return nil, outcome.refusal, true
	}
	commit := *outcome.commit
	return &commit, nil, true
}

// Refuses with code, recording it against the push id when the code is recordable.
func (self *fakeRecordRepo) refuseWithLock(pushId sidecar.Id, statement [sha256.Size]byte, code protocol.EvsRefusalCode) error {
	refusal := fakeRecordRefusal(code)
	if refusal.Recorded {
		self.outcomes[pushId] = &fakeRecordOutcome{statement: statement, refusal: refusal}
	}
	return refusal
}

// Keeps a commit for the push id's retries, and returns a copy.
func (self *fakeRecordRepo) commitWithLock(pushId sidecar.Id, statement [sha256.Size]byte, commit *sidecar.RecordStreamCommit) *sidecar.RecordStreamCommit {
	self.outcomes[pushId] = &fakeRecordOutcome{statement: statement, commit: commit}
	answer := *commit
	return &answer
}

// One sidecar's reach into the world.
type fakeRecordStreamsClient struct {
	world     *FakeRecordStreams
	sidecarId sidecar.Id
}

// Runs a mutating step between its barriers, calling subscribers after the commit with no lock held.
func (self *fakeRecordStreamsClient) mutate(step string, repoId sidecar.Id, commit func() (*sidecar.RecordStreamCommit, error)) (*sidecar.RecordStreamCommit, error) {
	self.world.hit("record_streams."+step+".before", repoId)
	var answer *sidecar.RecordStreamCommit
	var err error
	var callbacks []func(repoId sidecar.Id)
	func() {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		answer, err = commit()
		if err == nil {
			callbacks = self.world.subscribersWithLock(repoId)
		}
	}()
	for _, callback := range callbacks {
		callback(repoId)
	}
	self.world.hit("record_streams."+step+".after", repoId)
	return answer, err
}

// Runs a read under the lock, after its barrier.
func (self *fakeRecordStreamsClient) read(step string, repoId sidecar.Id, read func(repo *fakeRecordRepo, scope RecordStreamsScope) error) error {
	self.world.hit("record_streams."+step, repoId)
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repo, ok := self.world.repos[repoId]
	if !ok {
		return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	}
	return read(repo, repo.scopes[self.sidecarId])
}

func (self *fakeRecordStreamsClient) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	entryBytes, bodyBytes, err := fakeRecordPushBytes(push)
	if err != nil {
		return nil, err
	}
	return self.mutate("append", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if push == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		return self.appendWithLock(repo, push, entryBytes, bodyBytes, &fakeRecordAppendTarget{
			tag:    [][]byte{[]byte("append")},
			stream: repo.streams[self.sidecarId],
			refId:  FakeRecordStreamRefId(repoId, self.sidecarId),
			repoId: repoId,
			keep:   func(stream *fakeRecordStream) { repo.streams[self.sidecarId] = stream },
			ref:    FakeRecordRef{Kind: FakeRecordRefStream, SidecarId: self.sidecarId},
		})
	})
}

// Each entry's and body's bytes of a push, read from its blob as a binding reads it to seal it: nil for a nil push,
// which its commit refuses.
func fakeRecordPushBytes(push *sidecar.RecordStreamPush) ([][]byte, [][]byte, error) {
	entryBytes := [][]byte{}
	bodyBytes := [][]byte{}
	if push == nil {
		return entryBytes, bodyBytes, nil
	}
	for _, entry := range push.Entries {
		if entry == nil || entry.Entry == nil {
			return nil, nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		content, err := sidecar.RecordStreamBytes(entry.Entry)
		if err != nil {
			return nil, nil, err
		}
		entryBytes = append(entryBytes, content)
	}
	for _, body := range push.Bodies {
		if body == nil || body.Body == nil {
			return nil, nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		content, err := sidecar.RecordStreamBytes(body.Body)
		if err != nil {
			return nil, nil, err
		}
		bodyBytes = append(bodyBytes, content)
	}
	return entryBytes, bodyBytes, nil
}

// The stream a push goes to: a writer's own, or a merge stream.
type fakeRecordAppendTarget struct {
	// the statement digest's first parts, which tell the stream's pushes from another kind's
	tag [][]byte
	// the stream, nil before its first push; and a merge stream's close, which ends its pushes
	stream *fakeRecordStream
	closed bool
	// the stream's ref id and repo, for a new one's chain
	refId  sidecar.Id
	repoId sidecar.Id
	// makes a new stream the repo's
	keep func(stream *fakeRecordStream)
	// the ref the commit raises the push sequence for
	ref FakeRecordRef
}

// Commits push to target with the world's lock held: see the file header's stream rows.
func (self *fakeRecordStreamsClient) appendWithLock(repo *fakeRecordRepo, push *sidecar.RecordStreamPush, entryBytes [][]byte, bodyBytes [][]byte, target *fakeRecordAppendTarget) (*sidecar.RecordStreamCommit, error) {
	parts := append(slices.Clone(target.tag), push.WriterSidecarId[:], push.SlotId[:], fakeRecordPinBytes(push.AuthPin))
	for _, row := range push.SlotRows {
		parts = append(parts, binary.BigEndian.AppendUint32(nil, row.KeyIndex), row.Row)
	}
	for i, entry := range push.Entries {
		parts = append(parts, []byte(entry.Path), entryBytes[i])
	}
	for i, body := range push.Bodies {
		parts = append(parts, []byte("body"), []byte(body.Path), bodyBytes[i])
	}
	statement := fakeRecordStatement(parts...)
	if commit, err, ok := repo.retryAnswerWithLock(push.PushId, statement); ok {
		return commit, err
	}
	if !repo.scopes[self.sidecarId].Write {
		return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	if push.WriterSidecarId != self.sidecarId || target.closed {
		return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
	}
	if repo.gateClosed {
		return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED)
	}
	if !push.Carries() || self.world.settings.SlotRowCount < len(push.SlotRows) {
		return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	for i, row := range push.SlotRows {
		if 0 < i && row.KeyIndex <= push.SlotRows[i-1].KeyIndex {
			return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
	}
	if _, held := repo.slots[push.SlotId]; held {
		self.world.violateWithLock(fmt.Sprintf("push %s reuses slot %s another push holds", push.PushId, push.SlotId))
		return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	}
	stream := target.stream
	if stream == nil {
		stream = &fakeRecordStream{paths: map[string]bool{}, refId: target.refId, chain: sidecar.EvsChainStart(target.repoId, target.refId), versionPathBodies: map[uint64]map[string][]byte{}}
	}
	created := map[string]bool{}
	createdPaths := []string{}
	for _, entry := range push.Entries {
		createdPaths = append(createdPaths, entry.Path)
	}
	for _, body := range push.Bodies {
		createdPaths = append(createdPaths, body.Path)
	}
	for _, path := range createdPaths {
		if path == "" || created[path] {
			return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		created[path] = true
	}
	for _, path := range createdPaths {
		if stream.paths[path] {
			// creates only (§11.8's refs table), as evs's 5c answers a write of a path that stands
			return nil, repo.refuseWithLock(push.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		}
	}
	target.keep(stream)
	stream.version += 1
	stream.chain = sidecar.EvsChainNext(stream.chain, push.PushId, statement)
	commit := &sidecar.RecordStreamCommit{Version: stream.version, TimeMillis: self.world.clock.Now().UnixMilli()}
	version := &sidecar.RecordStreamVersion{
		Version:    commit.Version,
		PushId:     push.PushId,
		TimeMillis: commit.TimeMillis,
		AuthPin:    fakeRecordClonePin(push.AuthPin),
		SlotId:     push.SlotId,
		Chain:      bytes.Clone(stream.chain[:]),
	}
	for i, entry := range push.Entries {
		stream.paths[entry.Path] = true
		version.Entries = append(version.Entries, &sidecar.RecordStreamEntry{Path: entry.Path, Entry: sidecar.BlobOf(entryBytes[i])})
	}
	pathBodies := map[string][]byte{}
	for i, body := range push.Bodies {
		stream.paths[body.Path] = true
		version.Bodies = append(version.Bodies, &sidecar.RecordStreamBodyFile{Path: body.Path, PaddedByteCount: sidecar.EvsPadme(uint64(len(bodyBytes[i])))})
		pathBodies[body.Path] = bodyBytes[i]
	}
	stream.versionPathBodies[version.Version] = pathBodies
	stream.versions = append(stream.versions, version)
	rows := map[uint32][]byte{}
	for _, row := range push.SlotRows {
		rows[row.KeyIndex] = bytes.Clone(row.Row)
	}
	if 0 < len(push.Entries) {
		repo.slots[push.SlotId] = rows
	}
	repo.raiseWithLock(target.ref)
	return repo.commitWithLock(push.PushId, statement, commit), nil
}

func (self *fakeRecordStreamsClient) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	heads := []*sidecar.RecordStreamHead{}
	err := self.read("streams", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		for writerId, stream := range repo.streams {
			heads = append(heads, &sidecar.RecordStreamHead{SidecarId: writerId, Version: stream.version, RefId: stream.refId})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(heads, func(a, b *sidecar.RecordStreamHead) int { return bytes.Compare(a.SidecarId[:], b.SidecarId[:]) })
	return heads, nil
}

func (self *fakeRecordStreamsClient) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions := []*sidecar.RecordStreamVersion{}
	err := self.read("read_stream", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		read, err := repo.streams[writerSidecarId].versionsAfterWithLock(afterVersion)
		versions = read
		return err
	})
	if err != nil {
		return nil, err
	}
	return versions, nil
}

// The stream's versions after afterVersion, each a copy, none for a nil stream.
func (self *fakeRecordStream) versionsAfterWithLock(afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions := []*sidecar.RecordStreamVersion{}
	if self == nil {
		return versions, nil
	}
	for _, version := range self.versions {
		if version.Version <= afterVersion {
			continue
		}
		copied := &sidecar.RecordStreamVersion{
			Version:    version.Version,
			PushId:     version.PushId,
			TimeMillis: version.TimeMillis,
			AuthPin:    fakeRecordClonePin(version.AuthPin),
			SlotId:     version.SlotId,
			Chain:      bytes.Clone(version.Chain),
		}
		for _, entry := range version.Entries {
			// a blob of the reader's own, as a binding gives each read: its bytes are the held entry's, read again
			content, err := sidecar.RecordStreamBytes(entry.Entry)
			if err != nil {
				return nil, err
			}
			copied.Entries = append(copied.Entries, &sidecar.RecordStreamEntry{Path: entry.Path, Entry: sidecar.BlobOf(content)})
		}
		for _, body := range version.Bodies {
			copied.Bodies = append(copied.Bodies, &sidecar.RecordStreamBodyFile{Path: body.Path, PaddedByteCount: body.PaddedByteCount})
		}
		versions = append(versions, copied)
	}
	return versions, nil
}

// The body file at path that version of the writer's stream created, NOT_FOUND for none.
func (self *fakeRecordStreamsClient) ReadBody(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, version uint64, path string) (*sidecar.Blob, error) {
	var body []byte
	err := self.read("read_body", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		stream := repo.streams[writerSidecarId]
		if stream == nil {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		held, ok := stream.versionPathBodies[version][path]
		if !ok {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		body = bytes.Clone(held)
		self.world.sidecarBodyReads[self.sidecarId] += 1
		return nil
	})
	if err != nil {
		return nil, err
	}
	return sidecar.BlobOf(body), nil
}

func (self *fakeRecordStreamsClient) ReadSlot(ctx context.Context, repoId sidecar.Id, slotId sidecar.Id) (*sidecar.RecordSlot, error) {
	slot := &sidecar.RecordSlot{SlotId: slotId}
	err := self.read("read_slot", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		rows, ok := repo.slots[slotId]
		if !ok {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		for keyIndex, row := range rows {
			slot.Rows = append(slot.Rows, &sidecar.RecordSlotRow{KeyIndex: keyIndex, Row: bytes.Clone(row)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(slot.Rows, func(a, b *sidecar.RecordSlotRow) int { return cmp.Compare(a.KeyIndex, b.KeyIndex) })
	return slot, nil
}

func (self *fakeRecordStreamsClient) Deposit(ctx context.Context, repoId sidecar.Id, deposit *sidecar.RecordStreamDeposit) (*sidecar.RecordStreamCommit, error) {
	return self.mutate("deposit", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if deposit == nil || deposit.Batch == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		// an in-memory evs holds what it is given: the batch lent for this call, copied whole
		batch, err := sidecar.RecordStreamBytes(deposit.Batch)
		if err != nil {
			return nil, err
		}
		statement := fakeRecordStatement(
			[]byte("deposit"), deposit.DepositorSidecarId[:], deposit.DepositId[:], batch,
			fakeRecordPinBytes(deposit.AuthPin),
		)
		if commit, err, ok := repo.retryAnswerWithLock(deposit.PushId, statement); ok {
			return commit, err
		}
		scope := repo.scopes[self.sidecarId]
		if !scope.Deposit {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		if deposit.DepositorSidecarId != self.sidecarId {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
		}
		if repo.gateClosed {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED)
		}
		if len(batch) == 0 {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		now := self.world.clock.Now()
		receiptDay := fakeRecordReceiptDay{depositorId: self.sidecarId, day: now.UTC().Format(time.DateOnly)}
		if scope.ReceiptOnly {
			// §11.12's receipt budget: 429, which refuses nothing and records nothing
			if self.world.settings.ReceiptByteCount < len(batch) || self.world.settings.ReceiptDayCount <= repo.receiptCounts[receiptDay] {
				return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED)
			}
		}
		ref := repo.deposits[self.sidecarId]
		if ref == nil {
			ref = &fakeRecordDepositRef{depositIds: map[sidecar.Id]bool{}}
			repo.deposits[self.sidecarId] = ref
		}
		if ref.depositIds[deposit.DepositId] {
			// creates only (§11.8's refs table), as evs's 5g answers a creation of an id that stands
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		}
		ref.depositIds[deposit.DepositId] = true
		ref.version += 1
		if scope.ReceiptOnly {
			repo.receiptCounts[receiptDay] += 1
		}
		commit := &sidecar.RecordStreamCommit{Version: ref.version, TimeMillis: now.UnixMilli(), ConsumedThrough: ref.consumedThrough}
		// the deposit's one key, at index 0 of a slot of its own, which an ERASE or the CONSUME takes
		slotId := sidecar.NewEvsSlotId()
		repo.slots[slotId] = map[uint32][]byte{0: nil}
		ref.deposits = append(ref.deposits, &sidecar.RecordStreamDepositVersion{
			Version:    commit.Version,
			PushId:     deposit.PushId,
			TimeMillis: commit.TimeMillis,
			AuthPin:    fakeRecordClonePin(deposit.AuthPin),
			DepositId:  deposit.DepositId,
			Batch:      sidecar.BlobOf(batch),
			SlotId:     slotId,
		})
		repo.raiseWithLock(FakeRecordRef{Kind: FakeRecordRefDeposit, SidecarId: self.sidecarId})
		return repo.commitWithLock(deposit.PushId, statement, commit), nil
	})
}

func (self *fakeRecordStreamsClient) DepositRefs(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	heads := []*sidecar.RecordStreamHead{}
	err := self.read("deposit_refs", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read && !scope.Write {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		for depositorId, ref := range repo.deposits {
			heads = append(heads, &sidecar.RecordStreamHead{SidecarId: depositorId, Version: ref.version})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(heads, func(a, b *sidecar.RecordStreamHead) int { return bytes.Compare(a.SidecarId[:], b.SidecarId[:]) })
	return heads, nil
}

// Each standing deposit opens takes, given to visit in version order, a copy each, both asked with no lock held, as
// either may call the world again.
func (self *fakeRecordStreamsClient) ReadDeposits(ctx context.Context, repoId sidecar.Id, depositorSidecarId sidecar.Id, opens func(deposit *sidecar.RecordStreamDepositVersion) bool, visit func(deposit *sidecar.RecordStreamDepositVersion) error) error {
	deposits := []*sidecar.RecordStreamDepositVersion{}
	err := self.read("read_deposits", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read && !scope.Write {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		ref := repo.deposits[depositorSidecarId]
		if ref == nil {
			return nil
		}
		for _, deposit := range ref.deposits {
			copied := *deposit
			copied.AuthPin = fakeRecordClonePin(deposit.AuthPin)
			// the held batch, lent: a blob of bytes no one writes again
			deposits = append(deposits, &copied)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, deposit := range deposits {
		if opens != nil {
			stated := *deposit
			stated.Batch, stated.SlotId = nil, sidecar.Id{}
			if !opens(&stated) {
				continue
			}
		}
		if err := visit(deposit); err != nil {
			return err
		}
	}
	return nil
}

// Every deposit streams.ReadDeposits gives, in its order, each a copy: a test's whole view of a deposit ref, which a
// reader of the seam takes one deposit at a time.
func ReadRecordDeposits(ctx context.Context, streams sidecar.RecordStreams, repoId sidecar.Id, depositorSidecarId sidecar.Id) ([]*sidecar.RecordStreamDepositVersion, error) {
	deposits := []*sidecar.RecordStreamDepositVersion{}
	err := streams.ReadDeposits(ctx, repoId, depositorSidecarId, nil, func(deposit *sidecar.RecordStreamDepositVersion) error {
		// the batch is lent for the visit alone: kept as a copy of its bytes
		batch, err := sidecar.RecordStreamBytes(deposit.Batch)
		if err != nil {
			return err
		}
		copied := *deposit
		copied.Batch = sidecar.BlobOf(batch)
		deposits = append(deposits, &copied)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return deposits, nil
}

// A deposited entry's body opened under header (sidecar.RecordOpen), its sealed body read whole: a test's view of
// what an ingester checks as it streams by.
func OpenRecordDeposited(header *sidecar.StoredRecordHeader, entry *sidecar.RecordDepositedEntry) ([]byte, error) {
	sealedBody, err := sidecar.RecordStreamBytes(entry.SealedBody)
	if err != nil {
		return nil, err
	}
	return sidecar.RecordOpen(header, sealedBody, entry.Key, entry.Salt)
}

func (self *fakeRecordStreamsClient) Consume(ctx context.Context, repoId sidecar.Id, consume *sidecar.RecordStreamConsume) (*sidecar.RecordStreamCommit, error) {
	return self.mutate("consume", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if consume == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		parts := [][]byte{[]byte("consume"), consume.DepositorSidecarId[:]}
		for _, depositId := range consume.DepositIds {
			parts = append(parts, depositId[:])
		}
		parts = append(parts, binary.BigEndian.AppendUint64(nil, consume.ConsumedThrough))
		statement := fakeRecordStatement(parts...)
		if commit, err, ok := repo.retryAnswerWithLock(consume.PushId, statement); ok {
			return commit, err
		}
		return self.consumeWithLock(repo, repo.deposits[consume.DepositorSidecarId], consume, statement, FakeRecordRef{Kind: FakeRecordRefDeposit, SidecarId: consume.DepositorSidecarId})
	})
}

// Commits a CONSUME of ref's deposits, nil for a ref never deposited to, with the world's lock held: see the file
// header's CONSUME row.
func (self *fakeRecordStreamsClient) consumeWithLock(repo *fakeRecordRepo, ref *fakeRecordDepositRef, consume *sidecar.RecordStreamConsume, statement [sha256.Size]byte, raise FakeRecordRef) (*sidecar.RecordStreamCommit, error) {
	if !repo.scopes[self.sidecarId].Write {
		return nil, repo.refuseWithLock(consume.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	if len(consume.DepositIds) == 0 {
		return nil, repo.refuseWithLock(consume.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	if ref == nil {
		return nil, repo.refuseWithLock(consume.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	}
	standing := slices.ContainsFunc(ref.deposits, func(deposit *sidecar.RecordStreamDepositVersion) bool {
		return slices.Contains(consume.DepositIds, deposit.DepositId)
	})
	if !standing {
		return nil, repo.refuseWithLock(consume.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	}
	ref.deposits = slices.DeleteFunc(ref.deposits, func(deposit *sidecar.RecordStreamDepositVersion) bool {
		consumed := slices.Contains(consume.DepositIds, deposit.DepositId)
		if consumed {
			// evs deletes a consumed deposit's slot (§11.12)
			delete(repo.slots, deposit.SlotId)
		}
		return consumed
	})
	// evs's rule: the higher of the head's mark and the CONSUME's, never past the version consumed at
	ref.consumedThrough = max(ref.consumedThrough, min(consume.ConsumedThrough, ref.version))
	ref.version += 1
	commit := &sidecar.RecordStreamCommit{Version: ref.version, TimeMillis: self.world.clock.Now().UnixMilli()}
	repo.raiseWithLock(raise)
	return repo.commitWithLock(consume.PushId, statement, commit), nil
}

func (self *fakeRecordStreamsClient) Erase(ctx context.Context, repoId sidecar.Id, erase *sidecar.RecordStreamErase) (*sidecar.RecordStreamCommit, error) {
	return self.mutate("erase", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if erase == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		complete := []byte{0}
		if erase.Complete {
			complete[0] = 1
		}
		parts := [][]byte{[]byte("erase"), erase.ErasureId[:], complete, erase.SealedNote}
		if erase.Completion {
			parts = append(parts, []byte("completion"))
		}
		for _, key := range erase.Keys {
			parts = append(parts, key.SlotId[:], binary.BigEndian.AppendUint32(nil, key.KeyIndex))
		}
		statement := fakeRecordStatement(parts...)
		if commit, err, ok := repo.retryAnswerWithLock(erase.PushId, statement); ok {
			return commit, err
		}
		if !repo.scopes[self.sidecarId].Admin {
			return nil, repo.refuseWithLock(erase.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		if len(erase.Keys) == 0 || (erase.Completion && !erase.Complete) {
			return nil, repo.refuseWithLock(erase.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		heldCount := 0
		for _, key := range erase.Keys {
			if _, held := repo.slots[key.SlotId][key.KeyIndex]; held {
				heldCount += 1
			}
		}
		switch {
		case erase.Completion && 0 < heldCount:
			return nil, repo.refuseWithLock(erase.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		case heldCount == 0 && !(erase.Completion && repo.completionWithLock(erase)):
			return nil, repo.refuseWithLock(erase.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE)
		}
		erasure := &sidecar.RecordStreamErasure{
			Version:         uint64(len(repo.erasures) + 1),
			PushId:          erase.PushId,
			TimeMillis:      self.world.clock.Now().UnixMilli(),
			EraserSidecarId: self.sidecarId,
			ErasureId:       erase.ErasureId,
			Complete:        erase.Complete,
			Completion:      erase.Completion,
			SealedNote:      bytes.Clone(erase.SealedNote),
		}
		for _, key := range erase.Keys {
			delete(repo.slots[key.SlotId], key.KeyIndex)
			erasure.Keys = append(erasure.Keys, &sidecar.RecordSlotKey{SlotId: key.SlotId, KeyIndex: key.KeyIndex})
		}
		repo.erasures = append(repo.erasures, erasure)
		commit := &sidecar.RecordStreamCommit{Version: erasure.Version, TimeMillis: erasure.TimeMillis}
		repo.raiseWithLock(FakeRecordRef{Kind: FakeRecordRefErasure})
		return repo.commitWithLock(erase.PushId, statement, commit), nil
	})
}

// Whether evs takes erase, a completion ERASE naming only keys no slot holds, as QD-1137 has it: an earlier ERASE
// named each key it names, and the newest such carries no COMPLETION. A racing runner's twin completion, naming the key
// its twin took, stays NOTHING_TO_ERASE; after a late copy's ERASE one naming a key no completion took commits. Which
// erasure the keys' ERASEs were of is the readers' (completesWithLock).
func (self *fakeRecordRepo) completionWithLock(erase *sidecar.RecordStreamErase) bool {
	newestCompletion := map[sidecar.RecordSlotKey]bool{}
	for _, erasure := range self.erasures {
		for _, key := range erasure.Keys {
			newestCompletion[*key] = erasure.Completion
		}
	}
	for _, key := range erase.Keys {
		if completion, named := newestCompletion[*key]; !named || completion {
			return false
		}
	}
	return true
}

// Whether the committed ERASE at index ends its erasure as a reader reads it (QD-1137's readers): as its note says,
// but a completion only where an earlier ERASE of its erasure named each key it names. The lock held.
func (self *fakeRecordRepo) completesWithLock(index int) bool {
	erasure := self.erasures[index]
	if !erasure.Complete || !erasure.Completion {
		return erasure.Complete
	}
	named := map[sidecar.RecordSlotKey]bool{}
	for _, earlier := range self.erasures[:index] {
		if earlier.Completion || earlier.ErasureId != erasure.ErasureId {
			continue
		}
		for _, key := range earlier.Keys {
			named[*key] = true
		}
	}
	for _, key := range erasure.Keys {
		if !named[*key] {
			return false
		}
	}
	return true
}

func (self *fakeRecordStreamsClient) ReadErasures(ctx context.Context, repoId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamErasure, error) {
	erasures := []*sidecar.RecordStreamErasure{}
	err := self.read("read_erasures", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		for index, erasure := range repo.erasures {
			if erasure.Version <= afterVersion {
				continue
			}
			copied := *erasure
			copied.Complete = repo.completesWithLock(index)
			copied.SealedNote = bytes.Clone(erasure.SealedNote)
			copied.Keys = nil
			for _, key := range erasure.Keys {
				copied.Keys = append(copied.Keys, &sidecar.RecordSlotKey{SlotId: key.SlotId, KeyIndex: key.KeyIndex})
			}
			erasures = append(erasures, &copied)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return erasures, nil
}

func (self *fakeRecordStreamsClient) Subscribe(repoId sidecar.Id, callback func(repoId sidecar.Id)) func() {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.nextSubId += 1
	subscriberId := self.world.nextSubId
	if self.world.subscribers[repoId] == nil {
		self.world.subscribers[repoId] = map[uint64]func(repoId sidecar.Id){}
	}
	self.world.subscribers[repoId][subscriberId] = callback
	return func() {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		delete(self.world.subscribers[repoId], subscriberId)
	}
}

// Commits deposit to this sidecar's merge ref of migrationId: see the file header's merge row.
func (self *fakeRecordStreamsClient) MergeDeposit(ctx context.Context, repoId sidecar.Id, migrationId sidecar.Id, deposit *sidecar.RecordStreamDeposit) (*sidecar.RecordStreamCommit, error) {
	return self.mutate("merge_deposit", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if deposit == nil || deposit.Batch == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		// an in-memory evs holds what it is given: the batch lent for this call, copied whole
		batch, err := sidecar.RecordStreamBytes(deposit.Batch)
		if err != nil {
			return nil, err
		}
		statement := fakeRecordStatement(
			[]byte("merge deposit"), migrationId[:], deposit.DepositorSidecarId[:], deposit.DepositId[:], batch,
			fakeRecordPinBytes(deposit.AuthPin),
		)
		if commit, err, ok := repo.retryAnswerWithLock(deposit.PushId, statement); ok {
			return commit, err
		}
		if !repo.scopes[self.sidecarId].Write {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		if deposit.DepositorSidecarId != self.sidecarId {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
		}
		if repo.gateClosed {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED)
		}
		if len(batch) == 0 {
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		key := fakeRecordMergeKey{sidecarId: self.sidecarId, migrationId: migrationId}
		ref := repo.mergeRefs[key]
		if ref == nil {
			ref = &fakeRecordDepositRef{depositIds: map[sidecar.Id]bool{}}
			repo.mergeRefs[key] = ref
		}
		if ref.depositIds[deposit.DepositId] {
			// creates only, as a deposit ref's
			return nil, repo.refuseWithLock(deposit.PushId, statement, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		}
		ref.depositIds[deposit.DepositId] = true
		ref.version += 1
		commit := &sidecar.RecordStreamCommit{Version: ref.version, TimeMillis: self.world.clock.Now().UnixMilli(), ConsumedThrough: ref.consumedThrough}
		// the deposit's one key, at index 0 of a slot of its own, as a deposit's
		slotId := sidecar.NewEvsSlotId()
		repo.slots[slotId] = map[uint32][]byte{0: nil}
		ref.deposits = append(ref.deposits, &sidecar.RecordStreamDepositVersion{
			Version:    commit.Version,
			PushId:     deposit.PushId,
			TimeMillis: commit.TimeMillis,
			AuthPin:    fakeRecordClonePin(deposit.AuthPin),
			DepositId:  deposit.DepositId,
			Batch:      sidecar.BlobOf(batch),
			SlotId:     slotId,
		})
		repo.raiseWithLock(FakeRecordRef{Kind: FakeRecordRefMergeDeposit, SidecarId: self.sidecarId, Name: migrationId.String()})
		return repo.commitWithLock(deposit.PushId, statement, commit), nil
	})
}

// The repo's merge refs, by depositor and migration.
func (self *fakeRecordStreamsClient) MergeRefs(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordMergeHead, error) {
	heads := []*sidecar.RecordMergeHead{}
	err := self.read("merge_refs", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read && !scope.Write {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		for key, ref := range repo.mergeRefs {
			heads = append(heads, &sidecar.RecordMergeHead{SidecarId: key.sidecarId, MigrationId: key.migrationId, Version: ref.version})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	fakeRecordSortMergeHeads(heads)
	return heads, nil
}

// Each standing deposit of the merge ref given to visit in version order, as ReadDeposits gives a deposit ref's.
func (self *fakeRecordStreamsClient) ReadMergeDeposits(ctx context.Context, repoId sidecar.Id, depositorSidecarId sidecar.Id, migrationId sidecar.Id, visit func(deposit *sidecar.RecordStreamDepositVersion) error) error {
	deposits := []*sidecar.RecordStreamDepositVersion{}
	err := self.read("read_merge_deposits", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read && !scope.Write {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		ref := repo.mergeRefs[fakeRecordMergeKey{sidecarId: depositorSidecarId, migrationId: migrationId}]
		if ref == nil {
			return nil
		}
		for _, deposit := range ref.deposits {
			copied := *deposit
			copied.AuthPin = fakeRecordClonePin(deposit.AuthPin)
			deposits = append(deposits, &copied)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, deposit := range deposits {
		if err := visit(deposit); err != nil {
			return err
		}
	}
	return nil
}

// Commits a CONSUME on the depositor's merge ref of migrationId, as Consume does on a deposit ref.
func (self *fakeRecordStreamsClient) ConsumeMerge(ctx context.Context, repoId sidecar.Id, migrationId sidecar.Id, consume *sidecar.RecordStreamConsume) (*sidecar.RecordStreamCommit, error) {
	return self.mutate("consume_merge", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if consume == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		parts := [][]byte{[]byte("consume merge"), migrationId[:], consume.DepositorSidecarId[:]}
		for _, depositId := range consume.DepositIds {
			parts = append(parts, depositId[:])
		}
		parts = append(parts, binary.BigEndian.AppendUint64(nil, consume.ConsumedThrough))
		statement := fakeRecordStatement(parts...)
		if commit, err, ok := repo.retryAnswerWithLock(consume.PushId, statement); ok {
			return commit, err
		}
		ref := repo.mergeRefs[fakeRecordMergeKey{sidecarId: consume.DepositorSidecarId, migrationId: migrationId}]
		raise := FakeRecordRef{Kind: FakeRecordRefMergeDeposit, SidecarId: consume.DepositorSidecarId, Name: migrationId.String()}
		return self.consumeWithLock(repo, ref, consume, statement, raise)
	})
}

// Commits push to this sidecar's merge stream of migrationId: see the file header's merge row.
func (self *fakeRecordStreamsClient) AppendMerged(ctx context.Context, repoId sidecar.Id, migrationId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	entryBytes, bodyBytes, err := fakeRecordPushBytes(push)
	if err != nil {
		return nil, err
	}
	return self.mutate("append_merged", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if push == nil {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		key := fakeRecordMergeKey{sidecarId: self.sidecarId, migrationId: migrationId}
		merged := repo.mergeStreams[key]
		target := &fakeRecordAppendTarget{
			tag:    [][]byte{[]byte("append merged"), migrationId[:]},
			refId:  FakeRecordMergeRefId(repoId, self.sidecarId, migrationId),
			repoId: repoId,
			keep: func(stream *fakeRecordStream) {
				if merged == nil {
					merged = &fakeRecordMergeStream{}
					repo.mergeStreams[key] = merged
				}
				merged.stream = stream
			},
			ref: FakeRecordRef{Kind: FakeRecordRefMergeStream, SidecarId: self.sidecarId, Name: migrationId.String()},
		}
		if merged != nil {
			target.stream = merged.stream
			target.closed = merged.moved != nil
		}
		return self.appendWithLock(repo, push, entryBytes, bodyBytes, target)
	})
}

// Closes this sidecar's merge stream of migrationId with moved: see the file header's merge row.
func (self *fakeRecordStreamsClient) CloseMerged(ctx context.Context, repoId sidecar.Id, migrationId sidecar.Id, moved []byte, writerKeys [][]byte) error {
	_, err := self.mutate("close_merged", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if !repo.scopes[self.sidecarId].Admin {
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		merged := repo.mergeStreams[fakeRecordMergeKey{sidecarId: self.sidecarId, migrationId: migrationId}]
		if merged == nil || merged.stream == nil || merged.stream.version == 0 {
			// a stream with no history has nothing to vouch for
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		if merged.moved != nil {
			if bytes.Equal(merged.moved, moved) && slices.EqualFunc(merged.writerKeys, writerKeys, bytes.Equal) {
				return nil, nil
			}
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		}
		if _, ok := merged.movedBody(moved, self.sidecarId, repoId, migrationId); !ok {
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		merged.moved, merged.writerKeys = bytes.Clone(moved), fakeRecordCloneKeys(writerKeys)
		repo.raiseWithLock(FakeRecordRef{Kind: FakeRecordRefMergeStream, SidecarId: self.sidecarId, Name: migrationId.String()})
		return nil, nil
	})
	return err
}

// Files this sidecar's vouch for the ingester's closed merge stream of migrationId: see the file header's merge row.
func (self *fakeRecordStreamsClient) VouchMerged(ctx context.Context, repoId sidecar.Id, ingesterSidecarId sidecar.Id, migrationId sidecar.Id, moved []byte) error {
	_, err := self.mutate("vouch_merged", repoId, func() (*sidecar.RecordStreamCommit, error) {
		repo, ok := self.world.repos[repoId]
		if !ok {
			return nil, fakeRecordRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		}
		if !repo.scopes[self.sidecarId].Admin {
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		merged := repo.mergeStreams[fakeRecordMergeKey{sidecarId: ingesterSidecarId, migrationId: migrationId}]
		if merged == nil || merged.moved == nil {
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		closed, _ := merged.movedBody(merged.moved, ingesterSidecarId, repoId, migrationId)
		vouched, ok := merged.movedBody(moved, self.sidecarId, repoId, migrationId)
		if !ok || !bytes.Equal(vouched.GetSourceGenesisSha256(), closed.GetSourceGenesisSha256()) {
			return nil, fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		if merged.sidecarIdVouches[self.sidecarId] != nil {
			return nil, nil
		}
		if merged.sidecarIdVouches == nil {
			merged.sidecarIdVouches = map[sidecar.Id][]byte{}
		}
		merged.sidecarIdVouches[self.sidecarId] = bytes.Clone(moved)
		repo.raiseWithLock(FakeRecordRef{Kind: FakeRecordRefMergeVouch, SidecarId: self.sidecarId, Name: migrationId.String() + "/" + ingesterSidecarId.String()})
		return nil, nil
	})
	return err
}

// The repo's merge streams, each with its EvsMoved once closed and those that vouch for it.
func (self *fakeRecordStreamsClient) MergedStreams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordMergeHead, error) {
	heads := []*sidecar.RecordMergeHead{}
	err := self.read("merged_streams", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		for key, merged := range repo.mergeStreams {
			head := &sidecar.RecordMergeHead{
				SidecarId: key.sidecarId, MigrationId: key.migrationId, Version: merged.stream.version,
				Chain: bytes.Clone(merged.stream.chain[:]), RefId: merged.stream.refId, Moved: bytes.Clone(merged.moved),
				WriterKeys: fakeRecordCloneKeys(merged.writerKeys),
			}
			for _, signerId := range slices.SortedFunc(maps.Keys(merged.sidecarIdVouches), sidecar.Id.Cmp) {
				head.Vouches = append(head.Vouches, bytes.Clone(merged.sidecarIdVouches[signerId]))
			}
			heads = append(heads, head)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	fakeRecordSortMergeHeads(heads)
	return heads, nil
}

// A merge stream's versions after afterVersion, as ReadStream gives a stream's.
func (self *fakeRecordStreamsClient) ReadMerged(ctx context.Context, repoId sidecar.Id, ingesterSidecarId sidecar.Id, migrationId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions := []*sidecar.RecordStreamVersion{}
	err := self.read("read_merged", repoId, func(repo *fakeRecordRepo, scope RecordStreamsScope) error {
		if !scope.Read {
			return fakeRecordReadRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		}
		merged := repo.mergeStreams[fakeRecordMergeKey{sidecarId: ingesterSidecarId, migrationId: migrationId}]
		if merged == nil {
			return nil
		}
		read, err := merged.stream.versionsAfterWithLock(afterVersion)
		versions = read
		return err
	})
	if err != nil {
		return nil, err
	}
	return versions, nil
}

// The keys copied, nil for none.
func fakeRecordCloneKeys(keys [][]byte) [][]byte {
	cloned := [][]byte(nil)
	for _, key := range keys {
		cloned = append(cloned, bytes.Clone(key))
	}
	return cloned
}

// Merge heads in sidecar then migration order.
func fakeRecordSortMergeHeads(heads []*sidecar.RecordMergeHead) {
	slices.SortFunc(heads, func(a, b *sidecar.RecordMergeHead) int {
		if order := bytes.Compare(a.SidecarId[:], b.SidecarId[:]); order != 0 {
			return order
		}
		return bytes.Compare(a.MigrationId[:], b.MigrationId[:])
	})
}
