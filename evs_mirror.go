//go:build !ios_extension

// A full mirror of one repo (§11.13's durability rows, D-EVS-17, R-EVS-17, owner decisions 90, 94, 150; EVSB-M2-19):
// every record and object a committed push names, held in the repo's sealed mirror (evs_mirror_layout.go) as the
// customer's own copy, since no operator copy of the file clusters exists and slots live only on the cluster and here
// (owner decision 90). A site loss is recovered from mirrors by §19.10's re-seed (evs_reseed.go).
//
// What a sync holds, per ref of the repo, through the head evs answers:
//
//	stmt   each version's Signed EvsPush, walked from the mirror's last version and chain to the head as a replaying
//	       reader walks them (EvsVerifier), so a mirror never holds a statement that does not chain
//	rec    the push's record, part 0, and for a push in parts its seal record and every part record, a re-seeded
//	       push's parts reseed records (QD-818), each held to its statement (§11.6's checks row)
//	seg    every segment a push's new-objects section names, its SHA-256 its id; one the cache holds whole moves in
//	       from the cache rather than be read again (evs_mirror_cache.go)
//	slot   every slot a push's new-objects section names, as the wrapped bytes evs holds (fek-wrapped or
//	       drop-HPKE): the mirror never opens a slot
//	pmap   a PATH_EPOCH push's map parts, held to its path_map_sha256
//	keys   each generation a push names, asked of GkmClient, whose keychain holds the RK ladder (§10.5); the mirror
//	       keeps no key of its own
//
// ERASE first (§11.12's after row, §11.13's erasure row): the repo's erasure ref is synced before any other ref, and
// each ERASE the mirror takes drops the keys it names from the slot copies held, as evs does from its own (QD-096),
// before the next ref's objects are read, so no erased key is held past the sync that saw its ERASE. A copy left with
// no key is removed and counts as erased, not missing; so does a slot the mirror doesn't hold and evs, asked at the
// sync's end, holds no longer. The device that signs an ERASE keeps it (§19.10's 30-day window) by mirroring the
// erasure ref like any other. Where an import took the erasure ref's versions held, the ERASEs the store in use took
// since are applied all the same, for the slots of the refs that go on there.
//
// An ERASE that nothing says a standing admin signed (evs_erase_judged.go) takes no key from a copy held: evs dropped
// it, so the mirror may hold the last one. Its version waits in the state and is judged again at each sync, until its
// signer counts, an admin's ERASE names the same keys, or a person says so on this device (EraseWaiting): evs takes no
// second ERASE of a key it dropped, so no other device's answer comes here by itself. Whoever connects Sync shows
// WaitingErasures to the person, or a mail that was deleted in good faith stays readable from this copy.
//
// The mirror moves only forward: a head below the version it holds, or the same version on another chain, is evs's
// lie, alarmed and kept out (I-16). Where an import took the versions held (evs_imported.go) no head is a lie, and each
// is kept out: the mirror goes on holding what the store in use does not. A head past what is held tells which history
// it is by the statement the store has at the version held, since the clock may have been set between the two; one below
// it, which cannot, by the imports settled since the sync that left the mirror there, and by the clock where that sync was
// cut short. A ref is raised to the last version whose every introduced object is held; an object evs answers missing
// stays named in the mirror's state, which coverage reports (evs_mirror_coverage.go), and so does a segment a version
// names that another push introduced (evs_mirror_cited.go). A hash check (Check) rereads everything held, so a mirror that
// rotted on disk is reported partial, and the next sync reads back what it found absent.
//
// This device's own pins hold each listed head too, as the listing asked at them, taken before it (askRepo), never as
// another call of the client raised them since: a head below its ref's is a fork, alarmed. A ref the mirror holds
// whole is pinned with its walk from what the mirror held, judged against the pin as it then stands (evs_pin_walk.go),
// so a head another raise passed meanwhile stands where that raise's walk places it; where nothing does, the ref is
// synced again from a fresh listing, at most EvsSettings.ReadStaleRetryCount times, before the sync answers
// ErrEvsReadStale.
//
// Under the repo's prefix write rules (DESIGN-DETAILS 16.2.5's mirror row; EVS1-M6-04) every statement of a
// file-mode shared ref is judged from the ref's first version, change by change, from the bytes the mirror holds:
// the allowed changes are applied to the ref's fold, the names this device follows (evs_prefix.go), and an ignored
// event is journalled {ref, path, version, kind} in the evs component's sealed store for the repair and `ur status`.
// The bytes themselves are held either way: they are evs's history as it committed it, which a re-seed restores, and
// a version this device ignores is still a link of the chain. The fold is kept per ref under prefix-<ref_id>, and
// catches up at each sync from the version it stands at, so a rule set this device could not read yet holds only the
// judging back, never the copy.
//
// Bulk state stays on disk (QD-641): objects stream from evs's reply blobs into the sealed store, and the state file
// names at most MissingNameCount missing objects, counting the rest. A push's records and a map's parts wait in a blob
// until they check, and the checks, the hash check's too, read a record, a segment or a part at a time, so no push's
// parts, segment or map is whole in memory (owner decision 815). Format 2's newest-version rule and executed drops
// are evs_mirror_format2.go's (EVS2-M10-13), on a client whose format-2 reader is installed; one of format 1 alone
// refuses a format-2 repo. Safe for concurrent use: one sync or check runs at a time per mirror.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mirror's own state beside its families, under mirror/<repo>/: a name no family's key gives, so a listing of the
// families never shows it, and Forget takes it with them.
const evsMirrorStateName = "state"

var (
	// A head evs answered below the version the mirror holds, or at it on another chain: the mirror keeps what it holds.
	ErrEvsMirrorHeadLower = errors.New("evs: a head below the mirror")
	// A record evs served that does not hold the statement the mirror verified.
	ErrEvsMirrorRecordInvalid = errors.New("evs: a mirrored record of another statement")
)

// One repo's full mirror on this device.
type EvsMirror struct {
	client   *EvsClient
	repoId   Id
	store    *EvsMirrorStore
	settings *EvsMirrorSettings

	// told of each object newly held, by its bytes; nil for nobody (storage_home_engine.go)
	copied func(byteCount int64) error

	// one sync or check at a time, so two never race a ref's raise or the state file
	runLock sync.Mutex
}

// The full mirror of repoId on this client's store. settings nil takes the defaults. Nothing is read or written until
// a sync.
func NewEvsMirror(client *EvsClient, repoId Id, settings *EvsMirrorSettings) (*EvsMirror, error) {
	mirror, err := openEvsMirror(client, repoId, settings)
	if err != nil {
		return nil, err
	}
	mirror.store.keepFull()
	return mirror, nil
}

// A mirror over what this client's store happens to hold of repoId, to read held statements and records through. The
// store stays the kind it is: a cache goes on evicting, and loses what a proved drop lists.
func openEvsMirror(client *EvsClient, repoId Id, settings *EvsMirrorSettings) (*EvsMirror, error) {
	if settings == nil {
		settings = DefaultEvsMirrorSettings()
	}
	switch {
	case settings.HeadLag <= 0 || settings.CheckMaxAge <= 0 || settings.DropUnlistedAge <= 0 || settings.CitedAskInterval <= 0:
		return nil, fmt.Errorf("%w: a mirror's lag and ages are positive", errInvalidSettings)
	case settings.ReadObjectCount <= 0 || settings.ReadRangeCount <= 0 || settings.ReadRangeByteCount <= 0 || settings.MissingNameCount <= 0:
		return nil, fmt.Errorf("%w: a mirror's read bounds are positive", errInvalidSettings)
	}
	store, err := client.Mirror(repoId)
	if err != nil {
		return nil, err
	}
	return &EvsMirror{client: client, repoId: repoId, store: store, settings: settings}, nil
}

// The repo mirrored.
func (self *EvsMirror) RepoId() Id {
	return self.repoId
}

// The sealed objects the mirror holds.
func (self *EvsMirror) Store() *EvsMirrorStore {
	return self.store
}

// An object a push names that evs did not serve, as the state keeps it.
type EvsMirrorMissing struct {
	Family EvsMirrorFamily `json:"family"`
	// The object's key as its family names it (EvsMirrorKey.Name).
	Name string `json:"name"`
	// The ref and version whose push names it.
	RefId   Id     `json:"ref_id"`
	Version uint64 `json:"version"`
}

// One ref as the mirror's state keeps it, beside its refs/ record.
type EvsMirrorRefState struct {
	RefId Id `json:"ref_id"`
	// The newest head evs answered and the mirror verified, which the mirror may hold only part of.
	HeadVersion uint64 `json:"head_version"`
	// The time of the first version past what the mirror holds, the oldest it lacks; 0 when it holds the head.
	FirstMissingMs int64 `json:"first_missing_ms,omitempty"`
	// A head evs answered below the mirror, or forking from it, which the mirror kept out (I-16), or any head since an
	// import took what the mirror holds.
	Lower bool `json:"lower,omitempty"`
	// The version the mirror held as a sync ended that found it in the store's history, and the newest import settled
	// before the store showed it so, the zero id for none: one settled since is not of that history.
	HeldVersion  uint64 `json:"held_version,omitempty"`
	HeldImportId Id     `json:"held_import_id"`
}

// What the mirror keeps beside its families: what the last sync and check found.
type evsMirrorState struct {
	SyncedMs  int64                `json:"synced_ms,omitempty"`
	CheckedMs int64                `json:"checked_ms,omitempty"`
	Refs      []*EvsMirrorRefState `json:"refs,omitempty"`
	// The objects pushes name that evs did not serve, at most MissingNameCount of them, and how many in all.
	Missing      []*EvsMirrorMissing `json:"missing,omitempty"`
	MissingCount int                 `json:"missing_count,omitempty"`
	// Slots an applied ERASE emptied, which evs holds no more and coverage does not count missing.
	ErasedSlotIds []string `json:"erased_slot_ids,omitempty"`
	// The erasure ref's newest version whose ERASE the mirror applied.
	ErasedThrough uint64 `json:"erased_through,omitempty"`
	// The ERASEs applied of the store an import left in use, where it took the versions of the erasure ref held.
	ErasedSince *evsMirrorErasedSince `json:"erased_since,omitempty"`
	// Slots an ERASE named that the mirror didn't hold and no sync has read from evs since.
	StaleSlotIds []string `json:"stale_slot_ids,omitempty"`
	// The ERASEs nothing says an admin signed, whose keys the copies keep, at most evsErasureUncheckedCount of them:
	// one past it is not judged again.
	WaitingErasures []uint64 `json:"waiting_erasures,omitempty"`
	// What the last hash check found wrong, by object name.
	CheckFailures []string `json:"check_failures,omitempty"`
	// Generations a push names whose key gkm did not give.
	KeyGenerationsMissing []uint64 `json:"key_generations_missing,omitempty"`
	// The DROPs held that no held cancel names, those executed among them (evs_mirror_format2.go).
	PendingDrops []*EvsMirrorDrop `json:"pending_drops,omitempty"`
	// The segments held versions name that the mirror lacks (evs_mirror_cited.go), at most MissingNameCount of them, how
	// many in all, and when the held records were last gone through for the rest.
	Cited         []*EvsMirrorCited `json:"cited,omitempty"`
	CitedCount    int               `json:"cited_count,omitempty"`
	CitedLookedMs int64             `json:"cited_looked_ms,omitempty"`
	// Per ref, the lowest version whose dropped content the mirror never held, by one segment it names.
	DroppedLacking []*EvsMirrorMissing `json:"dropped_lacking,omitempty"`
	// The refs this device knows, evs leaves out of a whole list and the mirror lacks versions of, as the last sync that
	// asked evs of its drops found them, ascending: no drop is proved beside one.
	UnlistedRefIds []Id `json:"unlisted_ref_ids,omitempty"`
}

// How far a mirror applied the ERASEs of the store the import of MigrationId left in use: its own numbers, which are not
// those of the erasure ref's versions the mirror holds.
type evsMirrorErasedSince struct {
	MigrationId Id     `json:"migration_id"`
	Version     uint64 `json:"version"`
}

// The state the last sync and check left, empty before the first.
func (self *EvsMirror) loadState() (*evsMirrorState, error) {
	state := &evsMirrorState{}
	reader, err := self.store.store.Open(evsMirrorStateName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("%w: a mirror's state that does not parse", ErrSidecarStoreFailed)
	}
	return state, nil
}

// Replaces the state whole, durably.
func (self *EvsMirror) saveState(state *evsMirrorState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	writer, err := self.store.store.Create(evsMirrorStateName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// What one sync did.
type EvsMirrorSyncResult struct {
	// Versions newly held, over every ref.
	VersionCount int
	// Objects newly held: records, segments, slots and map parts.
	ObjectCount int
	// What those objects hold, in a migration's copy alone.
	ByteCount int64
	// ERASEs applied, and the slot copies they took keys from.
	ErasureCount     int
	RemovedSlotCount int
	// ERASEs that wait, as nothing says that an admin signed them: they took no key.
	WaitingErasureCount int
	// Objects a push names that evs did not serve.
	MissingCount int
	// Refs whose head evs answered below the mirror, or on the history an import brought in its place, kept out.
	LowerRefIds []Id
	// Format 2: replaced versionless versions' kind-5 segment copies the newest-version rule took out, and drops found
	// executed, whose copies elsewhere on this device went (evs_mirror_format2.go).
	CollectedCount int
	DropCount      int
	// Format 2: segments evs no longer serves that the mirror holds complete with no content, of a replaced
	// versionless version and of a version an executed drop lists, and with the latter its slots and the entry versions
	// evs withholds for one (evs_mirror_format2.go).
	ReplacedMissingCount int
	DroppedMissingCount  int
	// Versionless segments a move's source got back without after a loss (evs_reseed_lost.go).
	LostMissingCount int
}

// The missing objects this sync found, deduplicated by family and name.
type evsMirrorMissingSet struct {
	limit    int
	named    []*EvsMirrorMissing
	nameSet  map[string]bool
	count    int
	erasedOk map[string]bool
}

// Counts missing once by its family and name, naming it while under the limit.
func (self *evsMirrorMissingSet) add(missing *EvsMirrorMissing) {
	key := string(missing.Family) + "/" + missing.Name
	if self.nameSet[key] {
		return
	}
	self.nameSet[key] = true
	self.count += 1
	if len(self.named) < self.limit {
		self.named = append(self.named, missing)
	}
}

// Brings the mirror to the head of every ref evs lists: the erasure ref and its ERASEs first, then every other ref,
// then the slots an ERASE emptied read again. A ref whose head evs answers below the mirror is alarmed and kept as it
// is. Answers what changed; an error leaves what was held and the state of the last whole sync, but for what the versions
// taken since left to later syncs (keepWalked).
func (self *EvsMirror) Sync(ctx context.Context) (*EvsMirrorSyncResult, error) {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	// the pins the listing's heads are held to, as it asks at them
	asks, err := self.client.pins.askRepo(self.repoId)
	if err != nil {
		return nil, err
	}
	listedImportId, _, _, err := self.client.pins.importedErasures(self.repoId)
	if err != nil {
		return nil, err
	}
	// evs's word on the drops held, before the heads it speaks of are listed, both by one store (applyDrops)
	_, asked := self.client.http.selection(ctx)
	dropTable, err := self.askDrops(ctx, state.PendingDrops)
	if err != nil {
		return nil, err
	}
	heads, whole, endpoint, err := self.listHeadsFrom(ctx)
	if err != nil {
		return nil, err
	}
	if _, listed := self.client.http.selection(ctx); listed != asked || !whole {
		dropTable = nil
	}
	// each ref's read in flight until its raise, so another raise meanwhile keeps the chains that place its head
	for _, head := range heads {
		refId, _ := IdFromBytes(head.GetRefId())
		done := self.client.pins.beginRead(self.repoId, refId)
		defer done()
	}
	result := &EvsMirrorSyncResult{}
	missing := &evsMirrorMissingSet{limit: self.settings.MissingNameCount, nameSet: map[string]bool{}, erasedOk: map[string]bool{}}
	erasedSlotIds := evsMirrorSet(state.ErasedSlotIds)
	staleSlotIds := evsMirrorSet(state.StaleSlotIds)
	keyGenerations := map[uint64]bool{}
	run := &evsMirrorRun{
		mirror:         self,
		result:         result,
		missing:        missing,
		erasedSlotIds:  erasedSlotIds,
		staleSlotIds:   staleSlotIds,
		keyGenerations: keyGenerations,
		erasedThrough:  state.ErasedThrough,
		asks:           asks,
		dropTable:      dropTable,
		waiting:        state.WaitingErasures,
		erasedSince:    state.ErasedSince,
		drops:          state.PendingDrops,
		unlistedRefIds: state.UnlistedRefIds,
		listedImportId: listedImportId,
		refIdStates:    map[Id]*EvsMirrorRefState{},
	}
	for _, refState := range state.Refs {
		run.refIdStates[refState.RefId] = refState
	}
	for _, lacking := range state.DroppedLacking {
		run.noteDroppedLacking(lacking)
	}
	if err := run.applyWaitingErasures(ctx); err != nil {
		return nil, err
	}
	// a generation gkm gave no key for at an earlier sync is asked again, so a key still missing stays named
	for _, generation := range state.KeyGenerationsMissing {
		run.noteGeneration(ctx, generation)
	}
	refStates := []*EvsMirrorRefState{}
	for _, head := range heads {
		refId, _ := IdFromBytes(head.GetRefId())
		refState, err := run.syncRefAgain(ctx, head, asks.of(refId), endpoint)
		if err != nil {
			return nil, err
		}
		refStates = append(refStates, refState)
	}
	if err := run.rereadStaleSlots(ctx); err != nil {
		return nil, err
	}
	if err := run.readCited(ctx, state); err != nil {
		return nil, err
	}
	if err := run.applyDrops(ctx, refStates); err != nil {
		return nil, err
	}
	state.PendingDrops = run.drops
	state.DroppedLacking = run.droppedLackings()
	state.UnlistedRefIds = run.unlistedRefIds
	state.SyncedMs = self.client.clock.Now().UnixMilli()
	state.Refs = refStates
	state.Missing = missing.named
	state.MissingCount = missing.count
	state.ErasedThrough = run.erasedThrough
	state.WaitingErasures = run.waiting
	result.WaitingErasureCount = len(run.waiting)
	state.ErasedSince = run.erasedSince
	state.ErasedSlotIds = evsMirrorSortedKeys(erasedSlotIds)
	state.StaleSlotIds = evsMirrorSortedKeys(staleSlotIds)
	state.KeyGenerationsMissing = nil
	for generation, held := range keyGenerations {
		if !held {
			state.KeyGenerationsMissing = append(state.KeyGenerationsMissing, generation)
		}
	}
	slices.Sort(state.KeyGenerationsMissing)
	result.MissingCount = missing.count
	if err := self.saveState(state); err != nil {
		return nil, err
	}
	return result, nil
}

// The names as a set.
func evsMirrorSet(names []string) map[string]bool {
	set := map[string]bool{}
	for _, name := range names {
		set[name] = true
	}
	return set
}

// The members of set, sorted.
func evsMirrorSortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key, ok := range set {
		if ok {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

// Every ref evs lists for the repo, the erasure ref first, then by ref id, so ERASEs apply before any other ref's
// slots are read.
func (self *EvsMirror) listHeads(ctx context.Context) ([]*protocol.EvsHeadSummary, error) {
	heads, _, _, err := self.listHeadsFrom(ctx)
	return heads, err
}

// Returns the listed heads, whether evs says they are every ref of the repo, and the endpoint that answered, so DROP
// evidence stays with its source. `all` is the reply's last field, so an answer cut short that still parses lacks it.
func (self *EvsMirror) listHeadsFrom(ctx context.Context) ([]*protocol.EvsHeadSummary, bool, *evsHttpEndpoint, error) {
	reply := &protocol.EvsRefsReply{}
	endpoint, err := self.client.http.callMessageFrom(ctx, &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/refs",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/refs",
		repoId: self.repoId,
		role:   evsScopeRead,
		retry:  true,
	}, reply)
	if err != nil {
		return nil, false, nil, err
	}
	if reply.GetFormat() == 2 && self.client.format2Reader() == nil {
		// a format-2 repo is mirrored by a format-2 reader alone (evs_mirror_format2.go)
		return nil, false, nil, fmt.Errorf("%w: a format-2 repo's mirror needs the format-2 reader", ErrEvsFormatUnsupported)
	}
	erasureRefId := EvsErasureRefId(self.repoId)
	heads := []*protocol.EvsHeadSummary{}
	for _, head := range reply.GetRefs() {
		if _, err := IdFromBytes(head.GetRefId()); err != nil {
			return nil, false, nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
		}
		heads = append(heads, head)
	}
	rank := func(head *protocol.EvsHeadSummary) int {
		if bytes.Equal(head.GetRefId(), erasureRefId.Bytes()) {
			return 0
		}
		return 1
	}
	sort.SliceStable(heads, func(i int, j int) bool {
		if rank(heads[i]) != rank(heads[j]) {
			return rank(heads[i]) < rank(heads[j])
		}
		return bytes.Compare(heads[i].GetRefId(), heads[j].GetRefId()) < 0
	})
	return heads, reply.GetAll(), endpoint, nil
}

// One sync's work across refs.
type evsMirrorRun struct {
	mirror  *EvsMirror
	result  *EvsMirrorSyncResult
	missing *evsMirrorMissingSet
	// a move's copy: the DROPs of the log it copies (evs_reseed_dropped.go)
	replayDrops *evsReplayDrops
	// a move's copy: the staged segments of what it copied (evs_migration_staged.go)
	replayStaged *evsMigrationStaged
	// slot ids, hex, an ERASE emptied, and those it named that are to be read from evs
	erasedSlotIds  map[string]bool
	staleSlotIds   map[string]bool
	keyGenerations map[uint64]bool
	erasedThrough  uint64
	erasedSince    *evsMirrorErasedSince
	// this device's pins as the listing asked at them
	asks *evsPinRepoAsk
	// the newest import settled before the listing was asked for, the zero id for none, and each ref as the last whole
	// sync left it
	listedImportId Id
	refIdStates    map[Id]*EvsMirrorRefState
	// by segment id, what a held version names that the mirror lacks, and per ref the lowest version whose dropped content
	// it lacks (evs_mirror_cited.go)
	cited          map[string]evsMirrorRefVersion
	droppedLacking map[Id]*EvsMirrorMissing
	// the DROPs held whose apply has not run, and what evs said of them before the sync listed the heads, nil where it
	// was not asked or gave no answer (evs_mirror_format2.go)
	drops     []*EvsMirrorDrop
	dropTable *evsDropTable
	// the refs known here and left out of the list that the mirror lacks versions of
	unlistedRefIds []Id
	// the ERASEs that wait, and the erasure ref as this run judged it, nil before it had to
	waiting  []uint64
	erasures *evsMirrorErasures
	// a storage move's judge of the source's ERASEs (evs_migration_objects.go), nil before its first
	erasureRule *evsErasureRule
	// format 2, per ref: the segments and slots evs did not serve whose versions the walk's end judges, what the versions
	// the walk held the records of changed, and whether the ref's head was read again
	pending map[Id][]*evsMirrorPending
	changes map[Id]*evsPathChanges
	// the slots among pending, by id, to which later versions of the walk add themselves
	pendingSlots map[Id]map[string]*evsMirrorPending
	reread       map[Id]bool
	// per ref, the changes whose entry versions evs withheld, which the walk's end judges too (evs_mirror_elided.go)
	elided map[Id][]*evsMirrorElided
}

// syncRef, again from a fresh listing's head where this device's pin of the ref moved in a way nothing places while
// the sync walked it, at most ReadStaleRetryCount times (see the file header).
func (self *evsMirrorRun) syncRefAgain(
	ctx context.Context, summary *protocol.EvsHeadSummary, ask *evsPinAsk, endpoint *evsHttpEndpoint,
) (*EvsMirrorRefState, error) {
	mirror := self.mirror
	refId, _ := IdFromBytes(summary.GetRefId())
	listedImportId := self.listedImportId
	for staleCount := 0; ; staleCount += 1 {
		refState, err := self.syncRef(ctx, summary, ask, endpoint, listedImportId)
		if !errors.Is(err, ErrEvsReadStale) || mirror.client.settings.ReadStaleRetryCount <= staleCount {
			return refState, err
		}
		if ask, err = mirror.client.pins.ask(mirror.repoId, refId); err != nil {
			return nil, err
		}
		if listedImportId, _, _, err = mirror.client.pins.importedErasures(mirror.repoId); err != nil {
			return nil, err
		}
		heads, _, source, err := mirror.listHeadsFrom(ctx)
		if err != nil {
			return nil, err
		}
		listed := false
		for _, head := range heads {
			if bytes.Equal(head.GetRefId(), refId.Bytes()) {
				summary, endpoint, listed = head, source, true
			}
		}
		if !listed {
			return nil, ErrEvsReadStale
		}
	}
}

// Whether a settled import took versions the mirror held of the ref when it came.
func (self *EvsPinStore) importTookMirrored(repoId Id, held *EvsMirrorRef) (bool, error) {
	losses, err := self.importLosses(repoId, held.RefId, nil)
	return slices.ContainsFunc(losses, func(lost *evsImportLost) bool {
		return lost.loss.Version < held.Version && held.MirroredAt.Before(lost.taken.At)
	}), err
}

// Whether a settled import took what the mirror holds of the ref, whose head is version head with headChain, forked where
// it does not reach what is held. The statement the store has at the version held is the mirror's own where the store
// goes on from it, and another where it does not, whatever the clock said at either; for a head that does not reach it
// there is what the last sync noted of the version held, and the clock alone where it noted nothing. Where the clock says
// the mirror held the version since the import, another statement there is the import's only while the head goes on from
// this device's pin, else it is the broken chain it was.
func (self *evsMirrorRun) importTook(
	ctx context.Context, held *EvsMirrorRef, ask *evsPinAsk, head uint64, headChain [sha256.Size]byte, forked bool,
) (bool, error) {
	mirror := self.mirror
	client := mirror.client
	if held.Version == 0 {
		return false, nil
	}
	if noted := self.refIdStates[held.RefId]; forked && noted != nil && noted.HeldVersion == held.Version {
		losses, err := client.pins.importLosses(mirror.repoId, held.RefId, &noted.HeldImportId)
		return slices.ContainsFunc(losses, func(lost *evsImportLost) bool { return lost.loss.Version < held.Version }), err
	}
	before, err := client.pins.importTookMirrored(mirror.repoId, held)
	if err != nil || forked || head == held.Version {
		return before && forked, err
	}
	if _, _, imported, err := client.pins.importedErasures(mirror.repoId); err != nil || !imported {
		return false, err
	}
	own, err := self.heldBytes(EvsMirrorStatementKey(held.RefId, held.Version))
	if err != nil || own == nil {
		return before, err
	}
	statements, err := client.readLogWithin(ctx, mirror.repoId, held.RefId, held.Version, held.Version, client.verifier.movedFoldReplyByteCount())
	if err != nil {
		return false, err
	}
	if len(statements) != 1 {
		return false, fmt.Errorf("%w: a log with no version %d below its head", ErrEvsChainBroken, held.Version)
	}
	if bytes.Equal(statements[0].GetStatement(), own) {
		return false, nil
	}
	if !before && ask.pin != nil {
		reached, err := client.verifier.foldMoved(ctx, mirror.repoId, held.RefId, ask.pin.Version, ask.pin.Chain, head, nil)
		if err != nil {
			return false, err
		}
		if reached != headChain {
			return false, fmt.Errorf("%w: the log does not chain to the head", ErrEvsChainBroken)
		}
	}
	return true, nil
}

// One ref to its head, held to this device's pin of it at ask: the statements past what the mirror holds, walked and
// verified, then each version's objects, the ref raised to the last version held whole. importId is the newest import
// settled before the head was asked for.
func (self *evsMirrorRun) syncRef(
	ctx context.Context, summary *protocol.EvsHeadSummary, ask *evsPinAsk, endpoint *evsHttpEndpoint, importId Id,
) (*EvsMirrorRefState, error) {
	mirror := self.mirror
	client := mirror.client
	refId, _ := IdFromBytes(summary.GetRefId())
	refState := &EvsMirrorRefState{RefId: refId, HeadVersion: summary.GetVersion()}
	headChain, err := EvsChainFromBytes(summary.GetChain())
	if err != nil {
		return nil, fmt.Errorf("%w: a listed head's chain", ErrEvsReplyInvalid)
	}
	held, ok, err := mirror.store.Ref(refId)
	if err != nil {
		return nil, err
	}
	fromVersion, fromChain := uint64(0), EvsChainStart(mirror.repoId, refId)
	if ok {
		fromVersion, fromChain = held.Version, held.Chain
		if noted := self.refIdStates[refId]; noted != nil && noted.HeldVersion == held.Version {
			refState.HeldVersion, refState.HeldImportId = noted.HeldVersion, noted.HeldImportId
		}
	}
	forked := summary.GetVersion() < fromVersion || (summary.GetVersion() == fromVersion && headChain != fromChain)
	if !forked {
		// this device's own pin holds the head too, as the listing asked at it, the head the mirror holds among them: a
		// head below it is a fork, alarmed
		if err := client.verifier.checkAsked(ctx, mirror.repoId, refId, ask, summary.GetVersion(), headChain); err != nil {
			return nil, err
		}
	}
	lost := false
	if ok {
		if lost, err = self.importTook(ctx, held, ask, summary.GetVersion(), headChain, forked); err != nil {
			return nil, err
		}
	}
	if forked && !lost {
		// this listing may be the first this device sees of an import
		if fell, err := client.takeImportForked(ctx, mirror.repoId, refId); err != nil {
			return nil, err
		} else if fell {
			return nil, ErrEvsReadStale
		}
		// one settled there may have taken what is held and lowered no pin: a sync that found a later version's objects
		// missing raised the ref past its pin
		if ok {
			if lost, err = self.importTook(ctx, held, ask, summary.GetVersion(), headChain, forked); err != nil {
				return nil, err
			}
		}
		if !lost {
			client.verifier.alarmFork(mirror.repoId, refId, &EvsPin{RepoId: mirror.repoId, RefId: refId, Version: fromVersion, Chain: fromChain}, summary.GetVersion(), headChain)
		}
	}
	if forked && lost {
		// the import took what the mirror held, not what this device read of the store in use since
		if err := client.verifier.checkAsked(ctx, mirror.repoId, refId, ask, summary.GetVersion(), headChain); err != nil {
			return nil, err
		}
	}
	if forked || lost {
		// an import took the versions the mirror holds past its export: no fork, and however far the store in use has
		// gone on since, the mirror keeps them (evs_imported.go)
		refState.Lower = true
		self.result.LowerRefIds = append(self.result.LowerRefIds, refId)
		if lost && refId == EvsErasureRefId(mirror.repoId) {
			return refState, self.applyErasuresSince(ctx, summary.GetVersion())
		}
		return refState, nil
	}
	if refId == EvsErasureRefId(mirror.repoId) {
		// an ERASE past what is held may be one whose records were missing when a later one was applied, or another store's
		// under a number applied before an import
		self.erasedThrough = min(self.erasedThrough, fromVersion)
	}
	head := &EvsVerifiedHead{
		RepoId: mirror.repoId, RefId: refId, Head: summary, Version: summary.GetVersion(), Chain: headChain,
		FromVersion: fromVersion, ask: ask, fromChain: fromChain, ownStart: true,
	}
	if head.Version == fromVersion {
		// A compatible store can attest the held head even if its cache has never seen that history's DROPs.
		if err := self.reconcileCacheDrops(ctx, head, fromVersion, true, endpoint); err != nil {
			return nil, err
		}
		refState.HeldVersion, refState.HeldImportId = fromVersion, importId
		return refState, mirror.store.RaiseRef(&EvsMirrorRef{RefId: refId, Version: fromVersion, Chain: fromChain, MirroredAt: client.clock.Now()})
	}
	if err := mirror.askMovedBoundary(ctx, refId, summary); err != nil {
		return nil, err
	}
	// that may have settled one, before the log is asked for
	if importId, _, _, err = client.pins.importedErasures(mirror.repoId); err != nil {
		return nil, err
	}
	statements, err := client.readLog(ctx, mirror.repoId, refId, fromVersion+1, head.Version)
	if err != nil {
		return nil, err
	}
	walked, err := client.verifier.walk(ctx, mirror.repoId, refId, fromVersion, fromChain, statements, head.Version)
	if err != nil {
		return nil, err
	}
	if len(walked) == 0 || walked[len(walked)-1].Version != head.Version || walked[len(walked)-1].Chain != headChain {
		return nil, fmt.Errorf("%w: the log does not chain to the head", ErrEvsChainBroken)
	}
	head.Statements = walked
	wholes, records := make([]bool, len(walked)), make([]bool, len(walked))
	for i, statement := range walked {
		if wholes[i], records[i], err = self.mirrorVersion(ctx, head, statement); err != nil {
			return nil, err
		}
	}
	// format 2: what evs no longer serves of a replaced or dropped version, judged once the walk holds what follows it,
	// the head read again once when a replacement may have landed past it (evs_mirror_format2.go)
	reread, source, err := self.resolvePending(ctx, head, walked, wholes, records)
	if err != nil {
		return nil, err
	}
	if reread != nil {
		return self.syncRef(ctx, reread, ask, source, importId)
	}
	recordsThrough := fromVersion
	for i, statement := range walked {
		if !records[i] {
			break
		}
		recordsThrough = statement.Version
	}
	complete := len(walked)
	if missing := slices.Index(wholes, false); missing >= 0 {
		complete = missing
		refState.FirstMissingMs = walked[missing].Statement.Push.GetTimeMs()
	}
	if err := self.reconcileCacheDrops(ctx, head, recordsThrough, complete == len(walked), endpoint); err != nil {
		return nil, err
	}
	if err := self.reconcileCacheCancels(ctx, head, recordsThrough, endpoint); err != nil {
		return nil, err
	}
	if 0 < complete {
		// no later sync walks these versions once the ref is raised
		if err := self.keepWalked(); err != nil {
			return nil, err
		}
	}
	for _, statement := range walked[:complete] {
		if err := mirror.store.RaiseRef(&EvsMirrorRef{RefId: refId, Version: statement.Version, Chain: statement.Chain, MirroredAt: client.clock.Now()}); err != nil {
			return nil, err
		}
	}
	refState.HeldVersion, refState.HeldImportId = fromVersion+uint64(complete), importId
	if complete == len(walked) && !head.pinned {
		if err := client.verifier.Pin(head); err != nil {
			return nil, err
		}
	}
	if err := self.judgeRef(ctx, summary); err != nil {
		return nil, err
	}
	return refState, nil
}

// Takes the signed boundary of a moved history, where this client keeps none for the ref: a fresh mirror needs it before
// it judges the first statement of one. Asking above the listed head serves its marker without sending any statements
// or objects.
func (self *EvsMirror) askMovedBoundary(ctx context.Context, refId Id, summary *protocol.EvsHeadSummary) error {
	if self.client.MovedBoundary(self.repoId, refId) != nil {
		return nil
	}
	reply, objects, err := self.client.postRead(ctx, self.repoId, &protocol.EvsReadRequest{
		RefId: refId.Bytes(), PinVersion: math.MaxUint64 - 1, Fresh: true,
	})
	if err != nil {
		return err
	}
	objects.close()
	if reply.head.GetVersion() < summary.GetVersion() {
		return ErrEvsReadStale
	}
	if reply.head.GetVersion() == summary.GetVersion() && !bytes.Equal(reply.head.GetChain(), summary.GetChain()) {
		return fmt.Errorf("%w: the source changed the chain of its listed head", ErrEvsChainBroken)
	}
	return nil
}

// The fold's name in the mirror's sealed store, beside its families and its state.
func evsMirrorFoldName(refId Id) string {
	return "prefix-" + refId.String()
}

// Judges the versions of a file-mode shared ref the mirror holds past its fold, from the held statements and records
// (see the file header): each push folded in order, its ignored events journalled. Nothing for a client whose prefix
// rules are not enabled, a repo that is not general, or a ref the rules leave outside by its kind or mode. A set
// this device cannot read, or a version whose records the mirror lacks, stops the judging there until a later sync.
func (self *evsMirrorRun) judgeRef(ctx context.Context, summary *protocol.EvsHeadSummary) error {
	mirror := self.mirror
	client := mirror.client
	judge := client.prefixJudge()
	if judge == nil || protocol.EvsRefKind(summary.GetRefKind()) != protocol.EvsRefKind_EVS_REF_SHARED ||
		protocol.EvsRefMode(summary.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE {
		return nil
	}
	repo := client.Repo(mirror.repoId)
	if kind, err := repo.repoKind(); err != nil || kind != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil
	}
	refId, _ := IdFromBytes(summary.GetRefId())
	held, ok, err := mirror.store.Ref(refId)
	if err != nil || !ok {
		return err
	}
	fold := newEvsPrefixFold()
	if _, err := aclPrefixReadStoreJson(mirror.store.store, evsMirrorFoldName(refId), fold); err != nil {
		return err
	}
	if fold.Nodes == nil {
		fold.Nodes = map[string]*evsPrefixFoldNode{}
	}
	if held.Version <= fold.Through {
		return nil
	}
	keys := newEvsReadKeys(repo)
	journalled := []*EvsPrefixIgnored{}
	folded := false
	for version := fold.Through + 1; version <= held.Version; version += 1 {
		statementBytes, err := self.heldBytes(EvsMirrorStatementKey(refId, version))
		if err != nil {
			return err
		}
		if statementBytes == nil {
			break
		}
		statement, err := ParseEvsStatement(statementBytes)
		if errors.Is(err, ErrEvsFormatUnsupported) {
			statement, err = ParseEvsStatementFormat2(statementBytes)
		}
		if err != nil {
			return fmt.Errorf("%w: a held statement that does not parse", ErrEvsMirrorRecordInvalid)
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			return fmt.Errorf("%w: a held statement's push id", ErrEvsMirrorRecordInvalid)
		}
		// a record at a time (owner decision 815)
		check := newEvsMirrorRecordCheck(statement, int(statement.Push.GetPartCount())+1, false)
		// held to its DROP as the walk ended (evs_mirror_elided.go); the rules judge such a change as the file's it was
		check.elided = true
		whole := true
		for part := uint32(0); part <= statement.Push.GetPartCount(); part += 1 {
			recordBytes, err := self.heldBytes(EvsMirrorRecordKey(pushId, part))
			if err != nil {
				return err
			}
			if recordBytes == nil {
				whole = false
				continue
			}
			if whole {
				check.add(recordBytes)
			}
		}
		if !whole {
			break
		}
		payload, err := check.finish()
		if errors.Is(err, ErrEvsFormatUnsupported) {
			// a format-2 batch record, which this mirror does not read yet (EVS2-M10-13): judged when it does
			break
		}
		if err != nil {
			return err
		}
		ignored, err := judge.foldPush(ctx, repo, refId, keys, fold, &EvsVerifiedStatement{Version: version, Statement: statement}, payload)
		if evsPrefixUnread(err) {
			break
		}
		if err != nil {
			return err
		}
		journalled = append(journalled, ignored...)
		folded = true
	}
	if !folded {
		return nil
	}
	// the journal first: a kill between the two writes folds the same pushes again, and a unit is journalled once
	if err := judge.journalAdd(mirror.repoId, journalled); err != nil {
		return err
	}
	data, err := json.Marshal(fold)
	if err != nil {
		return err
	}
	return aclPrefixWriteStoreFile(mirror.store.store, evsMirrorFoldName(refId), data)
}

// Holds a version's statement, records, and objects. Reports complete content and complete signed records separately.
func (self *evsMirrorRun) mirrorVersion(
	ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement,
) (whole bool, records bool, err error) {
	mirror := self.mirror
	push := statement.Statement.Push
	refId := head.RefId
	if err := self.putStatement(refId, statement); err != nil {
		return false, false, err
	}
	self.result.VersionCount += 1
	self.noteGeneration(ctx, push.GetGeneration())
	checked, records, err := self.mirrorRecords(ctx, head, statement)
	if err != nil || !records {
		return false, records, err
	}
	if evsIsErase(statement) && refId == EvsErasureRefId(mirror.repoId) {
		if err := self.applyErasure(ctx, statement, checked); err != nil {
			return false, records, err
		}
	}
	slotIds := [][]byte{}
	for _, object := range checked.NewObjects {
		switch object.Kind {
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT:
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT:
			slotIds = append(slotIds, object.Id)
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
			// format 2's: it rides in its push's record, which the mirror holds whole, or lies apart as any segment
			if mirror.client.format2Reader() == nil {
				return false, records, fmt.Errorf("%w: new object kind %d", ErrEvsFormatUnsupported, object.Kind)
			}
		default:
			return false, records, fmt.Errorf("%w: new object kind %d", ErrEvsFormatUnsupported, object.Kind)
		}
	}
	// format 2: what judges a segment evs does not serve at the walk's end (evs_mirror_format2.go), and an entry version
	// it withheld
	self.noteChanges(head.RefId, statement.Version, checked)
	self.noteElided(head.RefId, statement, checked)
	names := self.segmentNames(statement, checked)
	if err := self.noteCited(head.RefId, statement, checked); err != nil {
		return false, records, err
	}
	segmentsWhole, err := self.mirrorSegments(ctx, head, statement, checked.segmentsApart(), names)
	if err != nil {
		return false, records, err
	}
	slotNames := self.slotNames(statement, checked)
	self.nameSlotsLater(head.RefId, slotNames)
	slotsWhole, err := self.mirrorSlots(ctx, head, statement, slotIds, slotNames)
	if err != nil {
		return false, records, err
	}
	mapWhole := true
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 && 0 < len(push.GetPathMapSha256()) {
		mapWhole, err = self.mirrorMap(ctx, head, statement)
		if err != nil {
			return false, records, err
		}
		if err := self.changes[head.RefId].noteMoves(mirror.store, head.RefId, statement, checked); err != nil {
			return false, records, err
		}
	}
	if segmentsWhole && slotsWhole && mapWhole {
		// format 2's newest-version rule and drops (evs_mirror_format2.go)
		if err := self.holdFormat2(ctx, head, statement, checked); err != nil {
			return false, records, err
		}
	}
	return segmentsWhole && slotsWhole && mapWhole, records, nil
}

// Puts a walked version's statement. A sync that found the version's objects missing left its statement and did not raise
// the ref, and an import may have taken that version since: the store in use has another there, which takes its place.
// With no import another statement is the conflict it is.
func (self *evsMirrorRun) putStatement(refId Id, statement *EvsVerifiedStatement) error {
	mirror := self.mirror
	key := EvsMirrorStatementKey(refId, statement.Version)
	put := func() error { return mirror.store.Put(key, bytes.NewReader(statement.Statement.Bytes)) }
	conflict := put()
	if !errors.Is(conflict, ErrEvsMirrorConflict) {
		return conflict
	}
	if _, _, imported, err := mirror.client.pins.importedErasures(mirror.repoId); err != nil {
		return err
	} else if !imported {
		return conflict
	}
	if held, ok, err := mirror.store.Ref(refId); err != nil {
		return err
	} else if ok && statement.Version <= held.Version {
		return conflict
	}
	if err := mirror.store.Remove(key); err != nil {
		return err
	}
	return put()
}

// Asks gkm for a generation's key, which its keychain keeps as the RK ladder; the mirror keeps no key itself.
func (self *evsMirrorRun) noteGeneration(ctx context.Context, generation uint64) {
	if generation == 0 {
		return
	}
	if _, asked := self.keyGenerations[generation]; asked {
		return
	}
	_, err := self.mirror.client.args.Gkm.RepoKey(ctx, self.mirror.repoId, generation)
	self.keyGenerations[generation] = err == nil
}

// The push's records, read from evs and held to the statement: part 0, and for a push in parts its seal and each part,
// then its payload checked as its stored seal is. They go a record at a time in part order through the checks
// (evsMirrorRecordCheck), those evs served staged on disk meanwhile, and into the mirror only once the push checks
// whole, so no more than a round's reply and one record is held (owner decision 815). A record evs serves that holds
// another statement fails the sync; one it does not serve is named missing, and its push checked no further.
func (self *evsMirrorRun) mirrorRecords(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*EvsCheckedPayload, bool, error) {
	return self.mirrorRecordsWithin(ctx, head, statement, nil, self.mirror.client.newBlobBudget(), nil)
}

// Checks one version's records with the caller's shared budget and optional multipart spool. An entry version evs sent
// as zeros is taken as Elided: hold holds each to a DROP before anything is kept, false leaving the version missing,
// and nil leaves them to the walk's end (resolvePending).
func (self *evsMirrorRun) mirrorRecordsWithin(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, spool *evsChangeSpool, budget *BlobBudget, hold func(walk evsChangeWalk) (bool, error)) (*EvsCheckedPayload, bool, error) {
	mirror := self.mirror
	push := statement.Statement.Push
	pushId, err := IdFromBytes(push.GetPushId())
	if err != nil {
		return nil, false, fmt.Errorf("%w: a push id", ErrEvsReplyInvalid)
	}
	partCount := push.GetPartCount()
	check := newEvsMirrorRecordCheck(statement.Statement, int(partCount)+1, mirror.client.format2Reader() != nil)
	check.spool, check.elided = spool, true
	check.scanPathTail = mirror.store.migrationReplay
	// The replies, staged records and spooled changes share the budget.
	staging := NewBlobWriter(mirror.client.args.Store, budget)
	defer staging.Abort()
	// where each record evs served is staged, by part
	stagedAt := map[uint32][2]int64{}
	stagedByteCount := int64(0)
	whole := true
	for start := uint32(0); start <= partCount; start += uint32(mirror.settings.ReadObjectCount) {
		end := min(partCount, start+uint32(mirror.settings.ReadObjectCount)-1)
		held := map[uint32]bool{}
		request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version}
		for part := start; part <= end; part += 1 {
			has, err := mirror.store.Has(EvsMirrorRecordKey(pushId, part))
			if err != nil {
				return nil, false, err
			}
			if has {
				held[part] = true
				continue
			}
			request.Pushes = append(request.Pushes, &protocol.EvsReadPush{PushId: pushId.Bytes(), Version: statement.Version, Part: part})
		}
		if err := func() error {
			var objects *evsReadObjects
			if 0 < len(request.Pushes) {
				if _, objects, err = mirror.client.postReadWithin(ctx, mirror.repoId, request, budget); err != nil {
					return err
				}
				defer objects.close()
			}
			for part := start; part <= end; part += 1 {
				key := EvsMirrorRecordKey(pushId, part)
				var recordBytes []byte
				if held[part] {
					if recordBytes, err = self.heldBytes(key); err != nil {
						return err
					}
				} else if blob := evsMirrorServedRecord(objects, pushId, part); blob != nil {
					if EvsBatchMaxRecordByteCount < blob.Size() {
						return fmt.Errorf("%w: a record of %d bytes", ErrEvsMirrorRecordInvalid, blob.Size())
					}
					if recordBytes, err = evsBlobBytes(blob); err != nil {
						return err
					}
					if whole {
						stagedAt[part] = [2]int64{stagedByteCount, int64(len(recordBytes))}
						if _, err := staging.Write(recordBytes); err != nil {
							return err
						}
						stagedByteCount += int64(len(recordBytes))
					}
				}
				if recordBytes == nil {
					name, _ := key.Name()
					self.missing.add(&EvsMirrorMissing{Family: EvsMirrorRecords, Name: name, RefId: head.RefId, Version: statement.Version})
					whole = false
					continue
				}
				if whole {
					check.add(recordBytes)
				}
			}
			return nil
		}(); err != nil {
			return nil, false, err
		}
	}
	if !whole {
		return nil, false, nil
	}
	checked, err := check.finish()
	if err != nil {
		return nil, false, err
	}
	proven := true
	if hold != nil {
		if proven, err = hold((&evsPushContent{Payload: checked, spool: spool}).EachChange); err != nil {
			return nil, false, err
		}
	}
	if !proven {
		name, _ := EvsMirrorRecordKey(pushId, 0).Name()
		self.missing.add(&EvsMirrorMissing{Family: EvsMirrorRecords, Name: name, RefId: head.RefId, Version: statement.Version})
		return nil, false, nil
	}
	staged, err := staging.Blob()
	if err != nil {
		return nil, false, err
	}
	defer staged.Close()
	stagedSizes := checked.stagedSizes()
	for part := uint32(0); part <= partCount; part += 1 {
		// a record held already is the one put before
		if at, ok := stagedAt[part]; ok {
			reader := NewBlobReader(BlobSection(staged, at[0], at[1]))
			err := mirror.store.Put(EvsMirrorRecordKey(pushId, part), reader)
			reader.Close()
			if err != nil {
				return nil, false, err
			}
		}
		if 0 < part && 0 < len(stagedSizes) {
			if err := self.holdPartStaged(stagedSizes, pushId, part); err != nil {
				return nil, false, err
			}
		}
		self.result.ObjectCount += 1
	}
	return checked, true, nil
}

// The blob of the record of pushId's part a reply carried, nil for none: the one evs sent from its start, else any.
func evsMirrorServedRecord(objects *evsReadObjects, pushId Id, part uint32) *Blob {
	if objects == nil {
		return nil
	}
	id := hex.EncodeToString(pushId.Bytes())
	if blob, ok := objects.objects[evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD, id: id, number: uint64(part)}]; ok {
		return blob
	}
	for key, blob := range objects.objects {
		if key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD && key.id == id && key.number == uint64(part) {
			return blob
		}
	}
	return nil
}

// A push's records held to its statement: part 0 a push or reseed record holding the statement and its payload, or
// for a push in parts a seal record holding the statement and parts 1 to n each a part record of it, a re-seeded
// push's parts reseed records holding a part's body (evs_reseed_record.go), the parts' payload checked as its stored
// seal is.
func evsMirrorCheckRecords(statement *EvsStatement, records [][]byte) (*EvsCheckedPayload, error) {
	return evsMirrorCheckRecordsOf(statement, records, false)
}

// evsMirrorCheckRecords of either format: with format2, a format-2 record, its staged tail matched to the push's staged
// segments, and a format-2 payload as stored (EvsCheckStoredPayload).
func evsMirrorCheckRecordsOf(statement *EvsStatement, records [][]byte, format2 bool) (*EvsCheckedPayload, error) {
	check := newEvsMirrorRecordCheck(statement, len(records), format2)
	for _, recordBytes := range records {
		check.add(recordBytes)
	}
	return check.finish()
}

// evsMirrorCheckRecordsOf's checks over a push's records as they are read, one at a time in part order, so a reader of
// the mirror holds one record and what the joined payload keeps, never a push's parts together (owner decision 815):
// part 0 a one-part push's record, checked as it comes, or a seal record, and then each part record's part through
// the stored seal's checks (evsSealChecker). What fails answers at finish, once the caller has read every record, as
// the whole check answers it: the first record in part order that is not its statement's, then the seal's own
// failure. Each record's SHA-256 is kept, for a caller that sends what was checked. Not safe for concurrent use.
type evsMirrorRecordCheck struct {
	statement   *EvsStatement
	format2     bool
	recordCount int
	added       int
	sha256s     [][sha256.Size]byte
	// a one-part push's payload; a push in parts' seal, once its record checks
	checked   *EvsCheckedPayload
	seal      *evsSealChecker
	recordErr error
	sealErr   error
	spool     *evsChangeSpool
	// Migration replays the original payload and needs no list of its checked tail moves.
	scanPathTail bool
	// An entry version of zeros is Elided in its change rather than refused; the caller holds it to a DROP.
	elided bool
}

// The checks over a push's recordCount records, part 0 first.
func newEvsMirrorRecordCheck(statement *EvsStatement, recordCount int, format2 bool) *evsMirrorRecordCheck {
	return &evsMirrorRecordCheck{statement: statement, format2: format2, recordCount: recordCount}
}

// A record of the reader's format.
func (self *evsMirrorRecordCheck) parse(recordBytes []byte) (*EvsBatchRecord, *EvsBatchRecordTail, error) {
	if self.format2 {
		return ParseEvsBatchRecordFormat2(recordBytes)
	}
	record, err := ParseEvsBatchRecord(recordBytes)
	return record, nil, err
}

// The next record, in part order.
func (self *evsMirrorRecordCheck) add(recordBytes []byte) {
	index := self.added
	self.added += 1
	self.sha256s = append(self.sha256s, sha256.Sum256(recordBytes))
	if self.recordErr != nil {
		return
	}
	record, tail, err := self.parse(recordBytes)
	if index == 0 {
		if err != nil {
			self.recordErr = fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
			return
		}
		if self.recordCount == 1 {
			self.checked, self.recordErr = self.checkOnePart(record, tail)
			return
		}
		if record.Type != protocol.EvsBatchRecordType_EVS_BATCH_SEAL {
			self.recordErr = fmt.Errorf("%w: a sealed push's part 0 of type %d", ErrEvsMirrorRecordInvalid, record.Type)
			return
		}
		statementBytes, _, err := ParseEvsSealRecordBody(record.Body)
		if err != nil || !bytes.Equal(statementBytes, self.statement.Bytes) {
			self.recordErr = ErrEvsMirrorRecordInvalid
			return
		}
		self.seal, self.sealErr = newEvsSealChecker(self.statement, self.recordCount-1, nil, true, false, true, false, self.spool)
		if self.sealErr == nil {
			self.seal.elided = self.elided
		}
		return
	}
	if err != nil {
		self.recordErr = ErrEvsMirrorRecordInvalid
		return
	}
	partStatement, partBytes, _, _, err := ParseEvsSealPartRecord(record)
	if err != nil || !bytes.Equal(partStatement, self.statement.Bytes) {
		self.recordErr = ErrEvsMirrorRecordInvalid
		return
	}
	if self.sealErr == nil {
		self.sealErr = self.seal.add(partBytes, nil)
	}
}

// The push's payload, every record added.
func (self *evsMirrorRecordCheck) finish() (*EvsCheckedPayload, error) {
	switch {
	case self.added != self.recordCount || self.recordCount == 0:
		return nil, fmt.Errorf("%w: %d records of %d", ErrEvsMirrorRecordInvalid, self.added, self.recordCount)
	case self.recordErr != nil:
		return nil, self.recordErr
	case self.recordCount == 1:
		return self.checked, nil
	case self.sealErr != nil:
		return nil, fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, self.sealErr)
	}
	checked, _, err := self.seal.finish()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
	}
	return checked, nil
}

// A one-part push's record held to its statement: a push or reseed record holding the statement and its payload, the
// payload checked as evs keeps it, and with format2 as stored, its staged tail matched to the push's staged segments.
func (self *evsMirrorRecordCheck) checkOnePart(first *EvsBatchRecord, tail *EvsBatchRecordTail) (*EvsCheckedPayload, error) {
	statement := self.statement
	if first.Type != protocol.EvsBatchRecordType_EVS_BATCH_PUSH && first.Type != protocol.EvsBatchRecordType_EVS_BATCH_RESEED {
		return nil, fmt.Errorf("%w: a one-part push's record of type %d", ErrEvsMirrorRecordInvalid, first.Type)
	}
	statementBytes, payload, err := ParseEvsPushRecordBody(first.Body)
	if err != nil || !bytes.Equal(statementBytes, statement.Bytes) {
		return nil, ErrEvsMirrorRecordInvalid
	}
	var checked *EvsCheckedPayload
	if self.scanPathTail && statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 {
		var pathTail *EvsCheckedPathTail
		if checked, pathTail, err = EvsCheckMappedRecordPayload(statement, payload, self.format2); err == nil {
			checked.tailSection = pathTail.section
		}
	} else if self.format2 {
		checked, err = evsCheckPayloadOf(statement, payload, &evsPayloadCheck{format2: true, stored: true, elided: self.elided})
	} else {
		// as evs keeps it, with no slot body: the mirror takes slots from slot reads (QD-806)
		return evsCheckPayloadOf(statement, payload, &evsPayloadCheck{stored: true, elided: self.elided})
	}
	if err != nil {
		return nil, err
	}
	if tail != nil && len(tail.Staged) != 0 {
		segments, err := tail.StagedSegments()
		if err != nil {
			return nil, err
		}
		if checked.Staged, err = evsMatchStaged(statement.Push, checked.NewObjects, segments); err != nil {
			return nil, err
		}
	}
	return checked, nil
}

// What the mirror holds under key, nil when it holds nothing there.
func (self *evsMirrorRun) heldBytes(key EvsMirrorKey) ([]byte, error) {
	reader, err := self.mirror.store.Open(key)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// The segments a push introduced that the mirror lacks, read whole by ranges in rounds within §11.9's bounds, each put
// under its SHA-256, which the store checks is its id.
func (self *evsMirrorRun) mirrorSegments(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, segments []*EvsNewObject, names map[string]*evsMirrorNamed) (bool, error) {
	mirror := self.mirror
	needed := []*EvsNewObject{}
	for _, segment := range segments {
		held, err := mirror.store.Has(EvsMirrorSegmentKey(segment.Id))
		if err != nil {
			return false, err
		}
		if !held {
			// a segment the cache holds whole moves into the family rather than be read again, and leaves the cache,
			// so what the sync holds is held once and never evicted (evs_mirror_cache.go)
			key := EvsMirrorSegmentKey(segment.Id)
			if held, err = mirror.client.cacheMoveSegment(mirror.repoId, segment.Id, func(body io.Reader) error {
				return mirror.store.Put(key, body)
			}); err != nil {
				return false, err
			}
			if held {
				self.result.ObjectCount += 1
			}
		}
		if !held {
			needed = append(needed, segment)
		}
	}
	whole := true
	for 0 < len(needed) {
		round := []*EvsNewObject{}
		byteCount := int64(0)
		for len(needed) > 0 && len(round) < mirror.settings.ReadRangeCount {
			size := int64(needed[0].PaddedSize)
			if 0 < len(round) && mirror.settings.ReadRangeByteCount < byteCount+size {
				break
			}
			round = append(round, needed[0])
			byteCount += size
			needed = needed[1:]
		}
		request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version}
		for _, segment := range round {
			request.Ranges = append(request.Ranges, &protocol.EvsReadRange{SegmentId: segment.Id, Offset: 0, Length: uint32(segment.PaddedSize)})
		}
		served := map[string]bool{}
		if err := func() error {
			_, objects, err := mirror.client.postRead(ctx, mirror.repoId, request)
			if err != nil {
				return err
			}
			defer objects.close()
			for key, blob := range objects.objects {
				if key.kind != protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT || key.offset != 0 {
					continue
				}
				segmentId, err := hex.DecodeString(key.id)
				if err != nil {
					continue
				}
				if err := mirror.store.Put(EvsMirrorSegmentKey(segmentId), blob.Reader()); err != nil {
					// a segment whose bytes are not its id is evs's lie: it stays missing
					if errors.Is(err, ErrEvsMirrorObjectInvalid) {
						continue
					}
					return err
				}
				served[key.id] = true
				self.result.ObjectCount += 1
			}
			return nil
		}(); err != nil {
			return false, err
		}
		for _, segment := range round {
			if !served[hex.EncodeToString(segment.Id)] {
				name, _ := EvsMirrorSegmentKey(segment.Id).Name()
				missing := &EvsMirrorMissing{Family: EvsMirrorSegments, Name: name, RefId: head.RefId, Version: statement.Version}
				if self.deferMissing(head.RefId, statement.Version, segment.Id, names, missing) {
					// judged at the walk's end: a replaced or dropped version's content is complete with none
					continue
				}
				self.missing.add(missing)
				whole = false
			}
		}
	}
	return whole, nil
}

// The slots a push introduced that the mirror lacks, read in rounds and put as evs holds them. A slot an applied
// ERASE emptied that evs no longer holds is erased, not missing, and one evs does not serve that a version names is
// judged at the walk's end, as a drop's job deletes its versions' slots and the purge a versionless path's.
func (self *evsMirrorRun) mirrorSlots(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, slotIds [][]byte, names map[string]*evsMirrorNamed) (bool, error) {
	mirror := self.mirror
	needed := [][]byte{}
	for _, slotId := range slotIds {
		// an emptied slot, or one an ERASE this sync took, which the sync's end reads again from evs
		if self.erasedSlotIds[hex.EncodeToString(slotId)] || self.staleSlotIds[hex.EncodeToString(slotId)] {
			continue
		}
		held, err := mirror.store.Has(EvsMirrorSlotKey(slotId))
		if err != nil {
			return false, err
		}
		if !held {
			needed = append(needed, slotId)
		}
	}
	served, err := self.readSlots(ctx, head.RefId, head.Version, needed)
	if err != nil {
		return false, err
	}
	whole := true
	for _, slotId := range needed {
		if !served[hex.EncodeToString(slotId)] {
			name, _ := EvsMirrorSlotKey(slotId).Name()
			missing := &EvsMirrorMissing{Family: EvsMirrorSlots, Name: name, RefId: head.RefId, Version: statement.Version}
			if self.deferMissing(head.RefId, statement.Version, slotId, names, missing) {
				continue
			}
			self.missing.add(missing)
			whole = false
		}
	}
	return whole, nil
}

// Reads slotIds from evs in rounds on refId's read and puts each served one, answering the hex ids served. A slot
// evs answers missing is left out.
func (self *evsMirrorRun) readSlots(ctx context.Context, refId Id, pinVersion uint64, slotIds [][]byte) (map[string]bool, error) {
	mirror := self.mirror
	served := map[string]bool{}
	for start := 0; start < len(slotIds); start += mirror.settings.ReadObjectCount {
		round := slotIds[start:min(len(slotIds), start+mirror.settings.ReadObjectCount)]
		request := &protocol.EvsReadRequest{RefId: refId.Bytes(), PinVersion: pinVersion}
		for _, slotId := range round {
			request.SlotIds = append(request.SlotIds, slotId)
		}
		if err := func() error {
			_, objects, err := mirror.client.postRead(ctx, mirror.repoId, request)
			if err != nil {
				return err
			}
			defer objects.close()
			for key, blob := range objects.objects {
				if key.kind != protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT {
					continue
				}
				slotId, err := hex.DecodeString(key.id)
				if err != nil || len(slotId) != 16 {
					continue
				}
				if blob.Size() == 0 {
					continue
				}
				if err := mirror.store.Put(EvsMirrorSlotKey(slotId), blob.Reader()); err != nil {
					return err
				}
				served[key.id] = true
				self.result.ObjectCount += 1
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}
	return served, nil
}

// A PATH_EPOCH push's map: part 1 read first for its part count, then the rest in rounds, each part streamed in part
// order through the map's hash (EvsPathMapHasher) into a blob, and once the whole is held to the statement's
// path_map_sha256, each put from there, so no part waits whole in memory and none goes into the mirror before its map
// checks (owner decision 815). Part 1 alone is read whole, for its count. A part evs does not serve is named missing.
func (self *evsMirrorRun) mirrorMap(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (bool, error) {
	mirror := self.mirror
	push := statement.Statement.Push
	mapSha256 := push.GetPathMapSha256()
	pathEpoch := push.GetPathEpoch()
	// the rounds' replies and the parts staged share one budget
	budget := mirror.client.newBlobBudget()
	staging := NewBlobWriter(mirror.client.args.Store, budget)
	defer staging.Abort()
	hasher := NewEvsPathMapHasher()
	// where each part is staged, part 1 first
	stagedAt := [][2]int64{}
	stagedByteCount := int64(0)
	stage := func(body io.Reader) error {
		counted := &evsCountingWriter{writer: staging}
		if err := hasher.AddFrom(io.TeeReader(body, counted)); err != nil {
			return err
		}
		stagedAt = append(stagedAt, [2]int64{stagedByteCount, counted.count})
		stagedByteCount += counted.count
		return nil
	}
	whole := true
	missingPart := func(part uint32) {
		name, _ := EvsMirrorMapPartKey(head.RefId, pathEpoch, mapSha256, part).Name()
		self.missing.add(&EvsMirrorMissing{Family: EvsMirrorMapParts, Name: name, RefId: head.RefId, Version: statement.Version})
		whole = false
	}
	// each part asked that a reply carried, in part order, handed to take; one it did not carry named missing
	readParts := func(parts []uint32, take func(part uint32, blob *Blob) error) error {
		request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version}
		for _, part := range parts {
			request.Maps = append(request.Maps, &protocol.EvsReadMap{PathEpoch: pathEpoch, MapSha256: mapSha256, Part: part})
		}
		_, objects, err := mirror.client.postReadWithin(ctx, mirror.repoId, request, budget)
		if err != nil {
			return err
		}
		defer objects.close()
		for _, part := range parts {
			blob := evsMirrorServedMapPart(objects, mapSha256, part)
			if blob == nil {
				missingPart(part)
				continue
			}
			if err := take(part, blob); err != nil {
				return err
			}
		}
		return nil
	}
	partCount := uint32(0)
	if err := readParts([]uint32{1}, func(part uint32, blob *Blob) error {
		if mirror.store.migrationReplay {
			count, err := evsMigrationMapPartCount(blob)
			if err != nil {
				return err
			}
			partCount = count
			reader := blob.Reader()
			defer reader.Close()
			return stage(reader)
		}
		firstPart, err := evsBlobBytes(blob)
		if err != nil {
			return err
		}
		pathMap, err := evsMirrorParsePathMap(firstPart)
		if err != nil {
			return err
		}
		if partCount = pathMap.GetParts(); partCount == 0 {
			return fmt.Errorf("%w: a path map of no parts", ErrEvsReplyInvalid)
		}
		return stage(bytes.NewReader(firstPart))
	}); err != nil || !whole {
		return false, err
	}
	for start := uint32(2); start <= partCount; start += uint32(mirror.settings.ReadObjectCount) {
		parts := []uint32{}
		for part := start; part <= min(partCount, start+uint32(mirror.settings.ReadObjectCount)-1); part += 1 {
			parts = append(parts, part)
		}
		if err := readParts(parts, func(part uint32, blob *Blob) error {
			defer blob.Close()
			if !whole {
				// past a part evs did not serve the map's hash cannot go on: only what is missing is named
				return nil
			}
			reader := blob.Reader()
			defer reader.Close()
			return stage(reader)
		}); err != nil {
			return false, err
		}
	}
	if !whole {
		return false, nil
	}
	if !bytes.Equal(hasher.Sum(), mapSha256) {
		return false, fmt.Errorf("%w: a path map that is not the one its statement names", ErrEvsReplyInvalid)
	}
	staged, err := staging.Blob()
	if err != nil {
		return false, err
	}
	defer staged.Close()
	for part, at := range stagedAt {
		reader := NewBlobReader(BlobSection(staged, at[0], at[1]))
		err := mirror.store.Put(EvsMirrorMapPartKey(head.RefId, pathEpoch, mapSha256, uint32(part+1)), reader)
		reader.Close()
		if err != nil {
			return false, err
		}
		self.result.ObjectCount += 1
	}
	return true, nil
}

// The blob of a map's part a reply carried, nil for none: the one evs sent from its start, else any.
func evsMirrorServedMapPart(objects *evsReadObjects, mapSha256 []byte, part uint32) *Blob {
	id := hex.EncodeToString(mapSha256)
	if blob, ok := objects.objects[evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_MAP_PART, id: id, number: uint64(part)}]; ok {
		return blob
	}
	for key, blob := range objects.objects {
		if key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_MAP_PART && key.id == id && key.number == uint64(part) {
			return blob
		}
	}
	return nil
}

// The statement the mirror holds at version of the erasure ref.
func (self *EvsMirror) erasureStatement(version uint64) (*EvsStatement, error) {
	reader, err := self.store.Open(EvsMirrorStatementKey(EvsErasureRefId(self.repoId), version))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	statement, err := ParseEvsStatement(data)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(data)
	}
	return statement, err
}

// An ERASE that waits in a mirror: nothing says that an admin signed it.
type EvsMirrorWaitingErasure struct {
	Version         uint64
	EraserSidecarId Id
	Time            time.Time
}

// The ERASEs that wait, oldest first, for a person to answer. Those of one device are one question.
func (self *EvsMirror) WaitingErasures() ([]*EvsMirrorWaitingErasure, error) {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	erasures := []*EvsMirrorWaitingErasure{}
	for _, version := range state.WaitingErasures {
		statement, err := self.erasureStatement(version)
		if err != nil {
			return nil, err
		}
		signerId, err := IdFromBytes(statement.Push.GetSignerSidecarId())
		if err != nil {
			return nil, err
		}
		erasures = append(erasures, &EvsMirrorWaitingErasure{Version: version, EraserSidecarId: signerId, Time: evsTime(statement.Push.GetTimeMs())})
	}
	return erasures, nil
}

// A person's answer that what the waiting ERASEs at versions name is to be erased: the copies drop it, without evs. A
// version that doesn't wait changes nothing. One cut off goes on when it is called again.
func (self *EvsMirror) EraseWaiting(ctx context.Context, versions []uint64) error {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	state, err := self.loadState()
	if err != nil {
		return err
	}
	run := &evsMirrorRun{
		mirror: self, result: &EvsMirrorSyncResult{}, missing: &evsMirrorMissingSet{nameSet: map[string]bool{}},
		erasedSlotIds: evsMirrorSet(state.ErasedSlotIds), staleSlotIds: evsMirrorSet(state.StaleSlotIds),
	}
	waiting := []uint64{}
	for _, version := range state.WaitingErasures {
		if !slices.Contains(versions, version) {
			waiting = append(waiting, version)
		} else if err := run.takeWaitingErasure(ctx, version); err != nil {
			return err
		}
	}
	state.WaitingErasures = waiting
	state.ErasedSlotIds = evsMirrorSortedKeys(run.erasedSlotIds)
	state.StaleSlotIds = evsMirrorSortedKeys(run.staleSlotIds)
	return self.saveState(state)
}

// The erasure ref as one run judged it: its statements from the first, and the ERASEs that don't count in full.
type evsMirrorErasures struct {
	head      *EvsVerifiedHead
	walked    []*EvsVerifiedStatement
	unchecked map[uint64]bool
}

// The statement at version of the erasure ref, judged with the rest of it.
func (self *evsMirrorRun) judgedErasure(ctx context.Context, version uint64) (statement *EvsVerifiedStatement, judged bool, err error) {
	if self.erasures == nil || self.erasures.head.Version < version {
		head, walked, unchecked, err := self.mirror.client.Repo(self.mirror.repoId).walkErasures(ctx, version-1)
		if err != nil {
			return nil, false, err
		}
		if walked == nil {
			return nil, false, ErrEvsReadStale
		}
		self.erasures = &evsMirrorErasures{head: head, walked: walked, unchecked: unchecked}
	}
	index := slices.IndexFunc(self.erasures.walked, func(statement *EvsVerifiedStatement) bool { return statement.Version == version })
	if index < 0 {
		return nil, false, fmt.Errorf("%w: no version %d of the erasure ref", ErrEvsChainBroken, version)
	}
	return self.erasures.walked[index], !self.erasures.unchecked[version], nil
}

// An ERASE taken from the erasure ref (§11.12's after row; the file header's ERASE paragraphs).
func (self *evsMirrorRun) applyErasure(ctx context.Context, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
	if statement.Version <= self.erasedThrough {
		return nil
	}
	of, judged, err := self.judgedErasure(ctx, statement.Version)
	if err != nil {
		return err
	}
	if of.Chain != statement.Chain {
		return fmt.Errorf("%w: another chain at version %d of the erasure ref", ErrEvsChainBroken, statement.Version)
	}
	if err := self.eraseSlots(checked.Erased, judged); err != nil {
		return err
	}
	// a version walked again may wait already
	self.waiting = slices.DeleteFunc(self.waiting, func(version uint64) bool { return version == statement.Version })
	switch {
	case judged:
		self.result.ErasureCount += 1
	case statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) != 0:
		// it destroyed nothing: the ERASE it ends waits by itself
	case len(self.waiting) < evsErasureUncheckedCount:
		self.waiting = append(self.waiting, statement.Version)
	default:
		self.mirror.client.log.Warningf("[evs]the ERASE at version %d of %s is not judged again: too many wait", statement.Version, self.mirror.repoId)
	}
	self.erasedThrough = statement.Version
	return nil
}

// The ERASEs of the store in use, where an import took the versions of the erasure ref the mirror holds: that history is
// kept as it is, and each ERASE past the last version both have, through head, is applied, oldest first. The next sync
// goes on from the first one whose records were missing, or that nothing says an admin signed, neither of which holds
// back one after it, else from the last one applied. One that nothing says an admin signed takes no key from a copy held:
// it is judged again at each sync, and is not in WaitingErasures, which reads the mirror's own statements.
func (self *evsMirrorRun) applyErasuresSince(ctx context.Context, head uint64) error {
	mirror := self.mirror
	client := mirror.client
	migrationId, version, imported, err := client.pins.importedErasures(mirror.repoId)
	if err != nil || !imported {
		return err
	}
	since := &evsMirrorErasedSince{MigrationId: migrationId, Version: version}
	if self.erasedSince != nil && self.erasedSince.MigrationId == migrationId {
		since.Version = self.erasedSince.Version
	}
	self.erasedSince = since
	if head <= since.Version {
		return nil
	}
	repo := client.Repo(mirror.repoId)
	read, err := repo.readHeadAlone(ctx, EvsErasureRefId(mirror.repoId), true)
	if err != nil {
		return err
	}
	walked, unchecked, err := repo.walkErasuresTo(ctx, read)
	if err != nil {
		return err
	}
	found := true
	for _, statement := range walked {
		if statement.Version <= since.Version {
			continue
		}
		flags := statement.Statement.Push.GetFlags()
		if flags&uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) != 0 {
			checked, records, err := self.mirrorRecords(ctx, read, statement)
			if err != nil {
				return err
			}
			if !records {
				// named missing, and taken by a sync that finds them
				found = false
				continue
			}
			judged := !unchecked[statement.Version]
			if err := self.eraseSlots(checked.Erased, judged); err != nil {
				return err
			}
			if judged {
				self.result.ErasureCount += 1
			} else if flags&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) == 0 {
				client.log.Warningf("[evs]the ERASE at version %d of %s in the store in use waits: nothing says an admin signed it", statement.Version, mirror.repoId)
				found = false
				continue
			}
		}
		if found {
			since.Version = statement.Version
		}
	}
	return nil
}

// Takes the ERASEs that waited and count now.
func (self *evsMirrorRun) applyWaitingErasures(ctx context.Context) error {
	waiting := []uint64{}
	for _, version := range self.waiting {
		judged, err := self.waitingErasureJudged(ctx, version)
		if err != nil {
			return err
		}
		if !judged {
			waiting = append(waiting, version)
		} else if err := self.takeWaitingErasure(ctx, version); err != nil {
			return err
		}
	}
	self.waiting = waiting
	return nil
}

// Whether the ERASE that waits at version counts now. Where an import took the versions held of the erasure ref, the store
// in use may have another there or none: the mirror's then waits for a person's answer alone (EraseWaiting).
func (self *evsMirrorRun) waitingErasureJudged(ctx context.Context, version uint64) (bool, error) {
	_, shared, imported, err := self.mirror.client.pins.importedErasures(self.mirror.repoId)
	if err != nil {
		return false, err
	}
	of, judged, err := self.judgedErasure(ctx, version)
	if imported && shared < version && (errors.Is(err, ErrEvsChainBroken) || errors.Is(err, ErrEvsReadStale)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	held, err := self.mirror.erasureStatement(version)
	if err != nil {
		return false, err
	}
	return judged && bytes.Equal(held.Bytes, of.Statement.Bytes), nil
}

// Drops what the ERASE at version names, from the statement and the record the mirror holds of it.
func (self *evsMirrorRun) takeWaitingErasure(ctx context.Context, version uint64) error {
	statement, err := self.mirror.erasureStatement(version)
	if err != nil {
		return err
	}
	head := &EvsVerifiedHead{RepoId: self.mirror.repoId, RefId: EvsErasureRefId(self.mirror.repoId), Version: version}
	checked, whole, err := self.mirrorRecords(ctx, head, &EvsVerifiedStatement{Statement: statement, Version: version})
	if err != nil {
		return err
	}
	if !whole {
		return fmt.Errorf("%w: the record of the ERASE at version %d", ErrEvsReseedMirrorPartial, version)
	}
	self.result.ErasureCount += 1
	return self.eraseSlots(checked.Erased, true)
}

// The key indexes erased names by slot, and the slots in the order it names them.
func evsErasedSlots(erased []*EvsErasedKey) ([]Id, map[Id][]uint32) {
	slotIds := []Id{}
	keyIndexes := map[Id][]uint32{}
	for _, key := range erased {
		if _, ok := keyIndexes[key.SlotId]; !ok {
			slotIds = append(slotIds, key.SlotId)
		}
		keyIndexes[key.SlotId] = append(keyIndexes[key.SlotId], uint32(key.KeyIndex))
	}
	return slotIds, keyIndexes
}

// Drops the keys of erased from the slot copies held where the ERASE is judged. A slot the mirror doesn't hold is read
// from evs at the end of the sync, after evs took its keys.
func (self *evsMirrorRun) eraseSlots(erased []*EvsErasedKey, judged bool) error {
	slotIds, keyIndexes := evsErasedSlots(erased)
	for _, slotId := range slotIds {
		slotIdHex := hex.EncodeToString(slotId.Bytes())
		held, err := self.mirror.store.Has(EvsMirrorSlotKey(slotId.Bytes()))
		if err != nil {
			return err
		}
		if held && !judged {
			continue
		}
		keyCount := 0
		if held {
			if keyCount, held, err = self.stripSlot(slotId.Bytes(), keyIndexes[slotId]); err != nil {
				return err
			}
			self.result.RemovedSlotCount += 1
		}
		if !held {
			self.staleSlotIds[slotIdHex] = true
		} else if keyCount == 0 {
			self.erasedSlotIds[slotIdHex] = true
		}
	}
	return nil
}

// Drops the keys at keyIndexes from the slot copy held, as evs does from its own (EvsSlotWithoutKeys), and answers the
// keys left in it. A copy left with none is removed, and so is one that doesn't open, which is not readable: evs's is
// to be read in its place. Dropping the same keys again changes nothing.
func (self *evsMirrorRun) stripSlot(slotId []byte, keyIndexes []uint32) (keyCount int, readable bool, err error) {
	store := self.mirror.store
	key := EvsMirrorSlotKey(slotId)
	var stripped []byte
	removedCount := 0
	slotBytes, err := self.heldBytes(key)
	if err == nil {
		stripped, removedCount, err = EvsSlotWithoutKeys(slotBytes, keyIndexes)
	}
	var slot *protocol.EvsSlotObject
	if err == nil {
		slot, err = EvsDecodeSlotObject(stripped)
	}
	if err != nil || len(slot.GetKeys()) == 0 {
		return 0, err == nil, store.Remove(key)
	}
	if removedCount == 0 {
		return len(slot.GetKeys()), true, nil
	}
	return len(slot.GetKeys()), true, store.Put(key, bytes.NewReader(stripped))
}

// Keeps what the versions walked so far left in the state of the last whole sync, durably, for no later sync walks them
// once the ref is raised, though this one fails or stops before its end. Of the ERASEs: the slots emptied and the slots
// to be read from evs, which would else count as missing for good, and the ERASEs that wait. Of the DROPs: each one met,
// which would else never be applied here, so that a full mirror kept what its owner dropped, and what of a ref's dropped
// content was never held.
func (self *evsMirrorRun) keepWalked() error {
	state, err := self.mirror.loadState()
	if err != nil {
		return err
	}
	before, err := json.Marshal(state)
	if err != nil {
		return err
	}
	state.ErasedSlotIds = evsMirrorSortedKeys(self.erasedSlotIds)
	state.StaleSlotIds = evsMirrorSortedKeys(self.staleSlotIds)
	state.WaitingErasures = self.waiting
	state.PendingDrops = self.drops
	state.DroppedLacking = self.droppedLackings()
	after, err := json.Marshal(state)
	if err != nil || bytes.Equal(before, after) {
		return err
	}
	return self.mirror.saveState(state)
}

// The slots an ERASE named and the mirror didn't hold, read from evs on the erasure ref's read: one evs holds has the
// keys left in it; one it no longer holds, every key in it erased, is erased.
func (self *evsMirrorRun) rereadStaleSlots(ctx context.Context) error {
	if len(self.staleSlotIds) == 0 {
		return nil
	}
	slotIds := [][]byte{}
	for slotIdHex := range self.staleSlotIds {
		slotId, err := hex.DecodeString(slotIdHex)
		if err == nil && len(slotId) == 16 {
			slotIds = append(slotIds, slotId)
		}
	}
	slices.SortFunc(slotIds, bytes.Compare)
	served, err := self.readSlots(ctx, EvsErasureRefId(self.mirror.repoId), 0, slotIds)
	if err != nil {
		return err
	}
	for _, slotId := range slotIds {
		slotIdHex := hex.EncodeToString(slotId)
		if !served[slotIdHex] {
			self.erasedSlotIds[slotIdHex] = true
		}
		delete(self.staleSlotIds, slotIdHex)
	}
	return nil
}

// A Signed EvsPathMap part's map, read without its signature, which the statement's path_map_sha256 binds.
func evsMirrorParsePathMap(part []byte) (*protocol.EvsPathMap, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(part, signed); err != nil {
		return nil, fmt.Errorf("%w: a path map part that does not parse", ErrEvsReplyInvalid)
	}
	pathMap := &protocol.EvsPathMap{}
	if err := proto.Unmarshal(signed.GetBody(), pathMap); err != nil {
		return nil, fmt.Errorf("%w: a path map part's body", ErrEvsReplyInvalid)
	}
	return pathMap, nil
}

// What one hash check found.
type EvsMirrorCheckResult struct {
	// Objects reread.
	ObjectCount int
	// What failed, by object name: a statement that does not chain, a record of another statement, a segment whose
	// bytes are not its id, a map that is not its statement's, a file whose seal fails.
	Failures []string
}

// Rereads everything the mirror holds (§11.13's status row's hash check): each ref's statements walked from C_0 to the
// version its refs/ record holds and held to that chain, each push's records held to its statement, each segment
// rehashed, each map rehashed against its statement. Records the check's time and failures, which coverage reads.
func (self *EvsMirror) Check(ctx context.Context) (*EvsMirrorCheckResult, error) {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	result := &EvsMirrorCheckResult{}
	fail := func(name string, reason string) {
		result.Failures = append(result.Failures, name+": "+reason)
	}
	refs, err := self.store.Refs()
	if err != nil {
		return nil, err
	}
	checkedSegments := map[string]bool{}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		statements := []*protocol.EvsReadStatement{}
		for version := uint64(1); version <= ref.Version; version += 1 {
			key := EvsMirrorStatementKey(ref.RefId, version)
			name, _ := key.Name()
			reader, err := self.store.Open(key)
			if errors.Is(err, ErrSidecarStoreAbsent) {
				fail(name, "absent")
				break
			}
			if err != nil {
				return nil, err
			}
			statementBytes, err := io.ReadAll(reader)
			reader.Close()
			result.ObjectCount += 1
			if err != nil {
				fail(name, err.Error())
				break
			}
			statements = append(statements, &protocol.EvsReadStatement{Version: version, Statement: statementBytes})
		}
		if len(statements) != int(ref.Version) {
			continue
		}
		walked, err := self.client.verifier.walk(ctx, self.repoId, ref.RefId, 0, EvsChainStart(self.repoId, ref.RefId), statements, ref.Version)
		refName := evsMirrorRefName(ref.RefId)
		if err != nil {
			fail(refName, err.Error())
			continue
		}
		if 0 < len(walked) && walked[len(walked)-1].Chain != ref.Chain {
			fail(refName, "the statements held do not chain to the version held")
			continue
		}
		// a segment the mirror lacks, rightly in format 2 of a replaced or dropped version (evs_mirror_format2.go)
		lack := self.newCheckLack()
		for _, statement := range walked {
			push := statement.Statement.Push
			pushId, _ := IdFromBytes(push.GetPushId())
			// a record at a time (owner decision 815)
			check := newEvsMirrorRecordCheck(statement.Statement, int(push.GetPartCount())+1, self.client.format2Reader() != nil)
			check.elided = true
			readable := true
			for part := uint32(0); part <= push.GetPartCount(); part += 1 {
				key := EvsMirrorRecordKey(pushId, part)
				name, _ := key.Name()
				recordBytes, err := self.readHeld(key)
				result.ObjectCount += 1
				if err != nil {
					fail(name, err.Error())
					readable = false
					break
				}
				check.add(recordBytes)
			}
			if !readable {
				continue
			}
			checked, err := check.finish()
			if err != nil {
				name, _ := EvsMirrorRecordKey(pushId, 0).Name()
				fail(name, err.Error())
				continue
			}
			lack.note(ref.RefId, statement, checked)
			if err := lack.changes.noteMoves(self.store, ref.RefId, statement, checked); err != nil {
				return nil, err
			}
			names := evsMirrorHeldNames(statement, checked)
			for _, object := range checked.segmentsApart() {
				if checkedSegments[hex.EncodeToString(object.Id)] {
					continue
				}
				checkedSegments[hex.EncodeToString(object.Id)] = true
				key := EvsMirrorSegmentKey(object.Id)
				name, _ := key.Name()
				sum, err := self.heldSha256(key)
				result.ObjectCount += 1
				if errors.Is(err, ErrSidecarStoreAbsent) && names[string(object.Id)] != nil {
					// judged with what the version names
					continue
				}
				if err != nil {
					fail(name, err.Error())
					continue
				}
				if !bytes.Equal(sum, object.Id) {
					fail(name, "its bytes are not its id")
				}
			}
			for _, segmentId := range slices.Sorted(maps.Keys(names)) {
				held, err := self.store.Has(EvsMirrorSegmentKey([]byte(segmentId)))
				if err != nil {
					return nil, err
				}
				if held {
					continue
				}
				if err := lack.hold(ref.RefId, statement, segmentId, names[segmentId]); err != nil {
					return nil, err
				}
			}
			if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 && 0 < len(push.GetPathMapSha256()) {
				parts, err := self.store.List(EvsMirrorMapParts, &ref.RefId)
				if err != nil {
					return nil, err
				}
				// the parts held, in part order, each streamed through the map's hash (owner decision 815)
				hasher := NewEvsPathMapHasher()
				for _, key := range parts {
					if key.PathEpoch != push.GetPathEpoch() || !bytes.Equal(key.ObjectId, push.GetPathMapSha256()) {
						continue
					}
					err := self.hashHeld(hasher, key)
					result.ObjectCount += 1
					if err != nil {
						name, _ := key.Name()
						fail(name, err.Error())
						continue
					}
				}
				if !bytes.Equal(hasher.Sum(), push.GetPathMapSha256()) {
					name, _ := EvsMirrorMapPartKey(ref.RefId, push.GetPathEpoch(), push.GetPathMapSha256(), 1).Name()
					fail(name, "the map held is not its statement's")
				}
			}
		}
		state.keepCited(lack.failures(fail), self.settings.MissingNameCount)
	}
	slots, err := self.store.List(EvsMirrorSlots, nil)
	if err != nil {
		return nil, err
	}
	for _, key := range slots {
		name, _ := key.Name()
		if _, err := self.readHeld(key); err != nil {
			fail(name, err.Error())
		}
		result.ObjectCount += 1
	}
	state.CheckedMs = self.client.clock.Now().UnixMilli()
	state.CheckFailures = result.Failures
	if err := self.saveState(state); err != nil {
		return nil, err
	}
	return result, nil
}

// The whole of what the mirror holds under key, its seal checked to its end: a statement, a record or a slot.
func (self *EvsMirror) readHeld(key EvsMirrorKey) ([]byte, error) {
	reader, err := self.store.Open(key)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// The SHA-256 of what the mirror holds under key, its seal checked to its end, streamed so a segment is never held
// whole (owner decision 815).
func (self *EvsMirror) heldSha256(key EvsMirrorKey) ([]byte, error) {
	reader, err := self.store.Open(key)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, reader); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}

// What the mirror holds under key, its seal checked to its end, streamed into a map's hash as its next part, which a
// part that fails to read leaves as it was.
func (self *EvsMirror) hashHeld(hasher *EvsPathMapHasher, key EvsMirrorKey) error {
	reader, err := self.store.Open(key)
	if err != nil {
		return err
	}
	defer reader.Close()
	return hasher.AddFrom(reader)
}
