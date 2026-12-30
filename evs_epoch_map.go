//go:build !ios_extension

// The path-epoch mapper (DESIGN-DETAILS 9.2.7, 9.2.2's map and tail rows; D-EVS-12, FS-4; owner decision 114;
// EVS1-M2-47): a writer that holds every name of a ref builds a signed map of every live path's tokens in the new
// epoch, uploads its parts, and commits them by a PATH_EPOCH push, after which evs's copy job moves each entry.
//
//	eligible  a device that writes the repo, on a shared or owned ref, with an index of every name: one registered
//	          for the ref (a mirror's, RegisterNameIndex), else the listed index; on a phone only while the index
//	          holds at most MobileMapNameCount names. Wrapped agents are eligible on the same terms
//	tick      on a new generation, a verified head, a PATH_EPOCH hint and a timer: r is the newest REMOVE generation
//	          held above the head's current epoch, or the head's due generation; none deletes any job. The newest
//	          generation held below r waits for gkm's delivery. A map seals names, so what follows goes on under
//	          EnsureWritable's generation g* alone, asked again before each part and before the push: while a
//	          removal has no generation yet the tick waits, and nothing goes out that a removed device could open.
//	          A job on disk resumes at its state where it was built for g*. A due builds
//	          nothing while two sources stand, every due being batched (QD-1046). Otherwise the job starts now for a
//	          device whose own EnsureWritable call returned r, else at due_by_ms less MapperBatchedLead plus
//	          U[0, MapperSpread), U seeded by (sidecar_id, ref_id, r)
//	build     on the index's head S, whose epoch state is the head's: per path ascending by new token path, its
//	          token path in p_new = g*, its sources the current epoch's then each listed source at or above its born,
//	          newest first, its name sealed in p_new; the root first, its paths empty and no sealed name. The moves
//	          sort on disk (QD-641): runs of at most MapPartFillByteCount and the build's 1 MiB budget
//	          (DeltaBaseMemoryByteCount) sorted in memory and written to run/<n>, then merged evsMapMergeRunCount at a
//	          time, so the build holds one run or that many readers, never the map (R-EVS-14). Parts close at
//	          MapPartFillByteCount, each one's moves going to disk in a Blob as the merge yields them; then each is read
//	          whole once, the one hold, since Sign takes a body whole, signed (evs-path-epoch) and written to part/<k>
//	          in pieces, hashed into path_map_sha256 as they go (owner decision 815); then the job record, durable
//	          before the first upload
//	upload    POST .../path-epoch per part not yet marked, MapUploadCount at once, each attempt's request streamed
//	          from part/<k>, its length counted by a read through it first, never the part whole in memory (owner
//	          decision 815), a 200 marking it; MAP_SOURCE, other bytes under the key, abandons
//	commit    on the head b, read fresh, whose current epoch must still be the job's source epoch: the tail, a move
//	          per path index.CreatedAfter(S) gives, removed ones included, its source the current epoch alone; the
//	          PATH_EPOCH push at g*'s pin naming the map's source and hash, in parts once its tail passes one, a
//	          git-mode ref's on its tip, under the
//	          index's publish lock P_r when it holds one (DESIGN-DETAILS 8.2.9), taking the seal lease first once an
//	          attempt lost the tip (409 NON_FAST_FORWARD). Answers: 200 done; 409 naming paths, a new head and tail,
//	          and after MapTailRefusalCount of them and 10 min past due_by_ms the block, then the push; 409
//	          MAP_SOURCE abandons and builds again; 409 MAP_PARTS uploads the parts again, a second abandoning; 409
//	          REF_MODE (an IMMUTABLE tag, which takes no map) abandons and maps nothing more on the ref for that
//	          generation; 412 EPOCH_SOURCES_FULL waits with the job kept; 412 PATH_EPOCH is done (an epoch at or above
//	          p_new stands); 412 GATE_CLOSED asks EnsureWritable again, whose newer generation abandons
//	abandon   deletes the job and its parts: on MAP_SOURCE, the head's current epoch reaching p_new, the oldest part
//	          past MapMaxAge, any generation but p_new being g* before the commit, and lost eligibility. The map is
//	          then made anew under g*, whose names a device removed meanwhile can't open
//	wake      a verified head showing a due or a removal this device holds, a new generation (NoteGeneration) and
//	          this device's own rotation ask the component's loop for a tick of the ref, once per head version, beside
//	          hints and the MapperSpread timer
//
// A restart resumes from the job record: the parts on disk are the bytes the map's hash names, so an upload continues
// where it stopped and never draws a nonce twice. Parts evs holds of an abandoned map are §2.2.5's to delete. Two
// mappers need no agreement: of two at one generation the second's PATH_EPOCH answers 412 PATH_EPOCH, and of two at
// two generations the second meets the between fence (409 MAP_SOURCE) and maps again.
//
// Not built here: FS-4's mapper schedules on barriers.
//
// On desktop and mobile legs. Safe for concurrent use: one job per ref at a time.

package sidecar

import (
	"bufio"
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The states a job record names.
const (
	evsMapJobUploading  = "uploading"
	evsMapJobCommitting = "committing"
)

var (
	// The mapper waits for its identity, start time, a source slot or a generation gkm has not delivered.
	errEvsMapperWait = errors.New("evs: the mapper waits")
	// The ref is not this device's to map: no index, or not a writer of a shared or owned ref.
	ErrEvsMapperNotEligible = errors.New("evs: not eligible to map the ref")
	// The job was abandoned and deleted: the next tick builds again.
	errEvsMapAbandoned = errors.New("evs: the map was abandoned")
)

// A registered index whose mount publishes the ref's pushes under one lock, P_r (DESIGN-DETAILS 8.2.9): the mapper's
// PATH_EPOCH takes it, so one device's pushes to the ref take turns. The local tier's replayed index implements it.
type EvsNameIndexPublisher interface {
	// Takes P_r, waiting for its holder. The answer releases it, once.
	LockPublish(ctx context.Context) (func(), error)
}

// A map job on disk: evs/epoch/<repo>/<ref>/job, its parts at part/<k> beside it (DESIGN-DETAILS 9.2.2).
type EvsMapJob struct {
	PNew          uint64   `json:"p_new"`
	SourceVersion uint64   `json:"source_version"`
	SourceChain   string   `json:"source_chain"`
	SourceEpoch   uint64   `json:"source_epoch"`
	Sources       []uint64 `json:"sources"`
	PathMapSha256 string   `json:"path_map_sha256"`
	PartCount     int      `json:"part_count"`
	Uploaded      []bool   `json:"uploaded"`
	BuiltMs       int64    `json:"built_ms"`
	State         string   `json:"state"`
	TailRefusals  int      `json:"tail_refusals"`
	PartsRetried  bool     `json:"parts_retried,omitempty"`
}

// The mapper of one client: the indexes registered per ref, and its jobs' bookkeeping. Under its own lock.
type evsMapper struct {
	client *EvsClient
	// the refs asked a tick of (see the file header's wake row), which the component's loop takes
	wakeups chan evsRefKey

	stateLock sync.Mutex
	indexes   map[evsRefKey]EvsNameIndex
	running   map[evsRefKey]bool
	// the job states it last reached per ref, which PathEpochStatus shows
	states map[evsRefKey]*EvsMapJob
	// per ref, the head version that last asked a tick, so the mapper's own head reads ask none again
	wokenAt map[evsRefKey]uint64
	// per ref, the generation whose PATH_EPOCH evs refused 409 REF_MODE: nothing is mapped there up to it
	refusedThrough map[evsRefKey]uint64
	// per ref, the last listed index built, which a tick on the same head, or a job's resume, takes again
	listed map[evsRefKey]*evsListedNameIndex
}

// The client's mapper, made on first use and registered as PathEpochStatus's source and the epochs' waker.
func (self *EvsClient) mapper() *evsMapper {
	self.epochs.stateLock.Lock()
	defer self.epochs.stateLock.Unlock()
	if mapper, ok := self.epochs.mapper.(*evsMapper); ok {
		return mapper
	}
	mapper := &evsMapper{
		client: self, wakeups: make(chan evsRefKey, self.settings.MapperWakeCount), indexes: map[evsRefKey]EvsNameIndex{},
		running: map[evsRefKey]bool{}, states: map[evsRefKey]*EvsMapJob{},
		wokenAt: map[evsRefKey]uint64{}, refusedThrough: map[evsRefKey]uint64{}, listed: map[evsRefKey]*evsListedNameIndex{},
	}
	self.epochs.mapper = mapper
	self.epochs.mapperStatus = mapper.status
	self.epochs.mapperWake = mapper.wake
	return mapper
}

// Asks a tick of the ref at headVersion, once per version and never while the ref's tick runs: see the file header's
// wake row. A full queue drops the ask, which the timer covers.
func (self *evsMapper) wake(repoId Id, refId Id, headVersion uint64) {
	key := evsRefKey{repoId: repoId, refId: refId}
	asked := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.running[key] || (headVersion != 0 && headVersion <= self.wokenAt[key]) {
			return false
		}
		if headVersion != 0 {
			self.wokenAt[key] = headVersion
		}
		return true
	}()
	if !asked {
		return
	}
	select {
	case self.wakeups <- key:
	default:
	}
}

// A new generation of a repo reached this device (gkm's delivery, a rotation): every ref this client pins in the repo
// is asked a tick, since a REMOVE generation is what a mapper maps to. The host's gkm wiring calls it as each
// generation arrives; this client's own rotation calls it too.
func (self *EvsClient) NoteGeneration(repoId Id) {
	mapper := self.mapper()
	for _, pin := range self.pins.loadedPins() {
		if pin.RepoId == repoId {
			mapper.wake(repoId, pin.RefId, 0)
		}
	}
}

// Registers a replayed index of every name of a ref: the seam EVS1-M2-33's and EVS1-M2-35's mirrors map through.
// The returned function removes it.
func (self *EvsClient) RegisterNameIndex(repoId Id, refId Id, index EvsNameIndex) func() {
	mapper := self.mapper()
	key := evsRefKey{repoId: repoId, refId: refId}
	mapper.stateLock.Lock()
	defer mapper.stateLock.Unlock()
	mapper.indexes[key] = index
	return func() {
		mapper.stateLock.Lock()
		defer mapper.stateLock.Unlock()
		if mapper.indexes[key] == index {
			delete(mapper.indexes, key)
		}
	}
}

// What PathEpochStatus shows of a ref's job.
func (self *evsMapper) status(repoId Id, refId Id) (string, int, int, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.states[evsRefKey{repoId: repoId, refId: refId}]
	if job == nil {
		return "", 0, 0, false
	}
	uploaded := 0
	for _, done := range job.Uploaded {
		if done {
			uploaded += 1
		}
	}
	state := EvsPathEpochStateUploading
	switch job.State {
	case evsMapJobCommitting:
		state = EvsPathEpochStateCommitting
	case "":
		state = EvsPathEpochStateBuilding
	}
	return state, uploaded, job.PartCount, true
}

// The job's directory in the component's sealed store.
func evsMapJobDirectory(repoId Id, refId Id) string {
	return "epoch/" + repoId.String() + "/" + refId.String() + "/"
}

// The job on disk, nil for none.
func (self *EvsRepo) loadMapJob(refId Id) (*EvsMapJob, error) {
	reader, err := self.client.args.Store.Open(evsMapJobDirectory(self.repoId, refId) + "job")
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	job := &EvsMapJob{}
	if err := json.Unmarshal(data, job); err != nil {
		return nil, fmt.Errorf("%w: a map job that does not parse", ErrSidecarStoreFailed)
	}
	return job, nil
}

// Writes the job durably.
func (self *EvsRepo) saveMapJob(refId Id, job *EvsMapJob) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	if err := self.writeStoreFile(evsMapJobDirectory(self.repoId, refId)+"job", data); err != nil {
		return err
	}
	mapper := self.client.mapper()
	mapper.stateLock.Lock()
	defer mapper.stateLock.Unlock()
	copied := *job
	mapper.states[evsRefKey{repoId: self.repoId, refId: refId}] = &copied
	return nil
}

// Deletes the job and its parts.
func (self *EvsRepo) deleteMapJob(refId Id) error {
	directory := evsMapJobDirectory(self.repoId, refId)
	entries, err := self.client.args.Store.List(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := self.client.args.Store.Remove(entry.Name); err != nil {
			return err
		}
	}
	mapper := self.client.mapper()
	mapper.stateLock.Lock()
	defer mapper.stateLock.Unlock()
	delete(mapper.states, evsRefKey{repoId: self.repoId, refId: refId})
	return nil
}

// A file of the sealed store, replaced durably: its bytes the pieces, one after another.
func (self *EvsRepo) writeStoreFile(name string, pieces ...[]byte) error {
	writer, err := self.client.args.Store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	for _, piece := range pieces {
		if _, err := writer.Write(piece); err != nil {
			return err
		}
	}
	return writer.Commit()
}

// The byte count of a part on disk, by a read through it that holds one of its sealed chunks at a time: the length
// its upload states before it streams the part (uploadMapPart).
func (self *EvsRepo) mapPartByteCount(name string) (int64, error) {
	reader, err := self.client.args.Store.Open(name)
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	return io.Copy(io.Discard, reader)
}

// One tick of the ref's mapper (see the file header's tick row): what the component runs on each verified head, hint
// and new generation and on its timer. nil when there is nothing to do or the job committed; errEvsMapperWait when
// it waits; another error when a step failed, which the next tick tries again.
func (self *EvsRepo) TickMapper(ctx context.Context, refId Id) (tickErr error) {
	mapper := self.client.mapper()
	key := evsRefKey{repoId: self.repoId, refId: refId}
	if !func() bool {
		mapper.stateLock.Lock()
		defer mapper.stateLock.Unlock()
		if mapper.running[key] {
			return false
		}
		mapper.running[key] = true
		return true
	}() {
		return errEvsMapperWait
	}
	defer func() {
		mapper.stateLock.Lock()
		defer mapper.stateLock.Unlock()
		delete(mapper.running, key)
	}()
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil {
		return err
	}
	epoch := head.Head.GetPathEpoch()
	current := evsCurrentEpoch(epoch)
	state := self.client.refEpochState(self.repoId, refId)
	removal, err := self.dueGeneration(ctx, state)
	if err != nil {
		return err
	}
	job, err := self.loadMapJob(refId)
	if err != nil {
		return err
	}
	defer func() {
		// A definitive loss of eligibility drops a saved job, including when it is discovered before signing.
		if job != nil && errors.Is(tickErr, ErrEvsMapperNotEligible) {
			if err := self.deleteMapJob(refId); err != nil {
				tickErr = err
			}
		}
	}()
	if removal == 0 || removal <= current {
		if job != nil {
			return self.deleteMapJob(refId)
		}
		return nil
	}
	if func() bool {
		mapper.stateLock.Lock()
		defer mapper.stateLock.Unlock()
		return removal <= mapper.refusedThrough[key]
	}() {
		// evs refused this ref a map at that generation (409 REF_MODE): an IMMUTABLE tag takes none
		return ErrEvsMapperNotEligible
	}
	index, err := self.eligibleIndex(ctx, head, job)
	if err != nil {
		return err
	}
	newest, err := self.client.args.Gkm.CurrentRepoKey(ctx, self.repoId)
	if err != nil {
		return err
	}
	if newest.Generation() < removal {
		return errEvsMapperWait
	}
	identity, _, err := self.mapperWriter(ctx)
	if err != nil {
		return err
	}
	if job != nil {
		sealing, err := self.mapSealKey(ctx)
		if err != nil {
			return err
		}
		if abandon := self.abandonReason(job, head, sealing.Generation()); abandon != "" {
			if err := self.deleteMapJob(refId); err != nil {
				return err
			}
			job = nil
		}
	}
	sourceCount := len(epoch.GetSources())
	if job == nil {
		switch {
		case self.client.settings.PathEpochBatchedMaxSourceCount <= sourceCount, self.client.settings.PathEpochMaxSourceCount <= sourceCount:
			return errEvsMapperWait
		}
		if start := self.mapperStart(identity.SidecarId, refId, epoch, removal); self.client.clock.Now().Before(start) {
			return errEvsMapperWait
		}
		sealing, err := self.mapSealKey(ctx)
		if err != nil {
			return err
		}
		if sealing.Generation() < removal {
			return errEvsMapperWait
		}
		// the key may have taken a while to come
		if _, _, err := self.mapperWriter(ctx); err != nil {
			return err
		}
		if job, err = self.buildMap(ctx, refId, head, index, sealing.Generation()); err != nil {
			return err
		}
	}
	if err := self.uploadMap(ctx, refId, job); err != nil {
		if errors.Is(err, errEvsMapAbandoned) {
			return fmt.Errorf("%w: %w", errEvsMapperWait, err)
		}
		return err
	}
	return self.commitMap(ctx, refId, job, index)
}

// The generation a map's names are sealed under now: EnsureWritable's, or the wait for it.
func (self *EvsRepo) mapSealKey(ctx context.Context) (*EvsRepoKey, error) {
	key, err := self.client.args.Gkm.EnsureWritable(ctx, self.repoId)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errEvsMapperWait, err)
	case key == nil:
		return nil, errEvsMapperWait
	}
	return key, nil
}

// Why a job on disk is abandoned on head with g* the generation that names are sealed under now, empty when it stands: the
// head's current epoch reached its p_new, its oldest part passed MapMaxAge, or another generation than p_new is g*.
func (self *EvsRepo) abandonReason(job *EvsMapJob, head *EvsVerifiedHead, sealing uint64) string {
	switch {
	case job.PNew <= evsCurrentEpoch(head.Head.GetPathEpoch()):
		return "the epoch landed"
	case self.client.settings.MapMaxAge < self.client.clock.Now().Sub(time.UnixMilli(job.BuiltMs)):
		return "past MapMaxAge"
	case job.PNew != sealing:
		return "another generation"
	}
	return ""
}

// Takes a fresh writer snapshot. A replica can withdraw its identity while a tick is in flight. Keep its job until
// the identity returns and its eligibility can be checked again.
func (self *EvsRepo) mapperWriter(ctx context.Context) (*SidecarIdentity, GkmAuthView, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	config, err := self.client.verifier.config()
	if err != nil {
		return nil, nil, err
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return nil, nil, errEvsMapperWait
	}
	if !slices.Contains(config.RepoWriters(self.repoId), identity.SidecarId) {
		return nil, nil, ErrEvsMapperNotEligible
	}
	return identity, config, nil
}

// The index the ref maps from, or ErrEvsMapperNotEligible: see the file header's eligible row. A listed index is kept
// between ticks: taken again on the same head, and by a job on disk whatever the head, since a job walks its tail
// from its source and needs of a listing at or past that source only the directories it names.
func (self *EvsRepo) eligibleIndex(ctx context.Context, head *EvsVerifiedHead, job *EvsMapJob) (EvsNameIndex, error) {
	refKind := head.Head.GetRefKind()
	if refKind != protocol.EvsRefKind_EVS_REF_SHARED && refKind != protocol.EvsRefKind_EVS_REF_OWNED {
		return nil, ErrEvsMapperNotEligible
	}
	// a git-mode ref maps as a file-mode one, its entries being its tip's tree (DESIGN-DETAILS 8.2.10), and commits
	// on its tip (commitMap)
	if _, _, err := self.mapperWriter(ctx); err != nil {
		return nil, err
	}
	mapper := self.client.mapper()
	key := evsRefKey{repoId: self.repoId, refId: head.RefId}
	mapper.stateLock.Lock()
	index := mapper.indexes[key]
	listed := mapper.listed[key]
	mapper.stateLock.Unlock()
	if index == nil {
		reuse := listed != nil && (listed.head.Version == head.Version && listed.head.Chain == head.Chain ||
			job != nil && job.SourceVersion <= listed.head.Version)
		if !reuse {
			var err error
			if listed, err = newEvsListedNameIndex(ctx, self, head.RefId, self.client.settings.ListedIndexRoundCount); err != nil {
				return nil, err
			}
			mapper.stateLock.Lock()
			mapper.listed[key] = listed
			mapper.stateLock.Unlock()
		}
		index = listed
	}
	if self.client.settings.MapperMobile && self.client.settings.MobileMapNameCount < evsIndexCount(ctx, index) {
		return nil, ErrEvsMapperNotEligible
	}
	return index, nil
}

// How many paths an index holds.
func evsIndexCount(ctx context.Context, index EvsNameIndex) int {
	count := 0
	index.Walk(ctx, func(path *EvsIndexedPath) error {
		count += 1
		return nil
	})
	return count
}

// When the ref's job may start (see the file header's tick row), U seeded by (sidecar_id, ref_id, r).
func (self *EvsRepo) mapperStart(sidecarId Id, refId Id, epoch *protocol.EvsPathEpoch, removal uint64) time.Time {
	if self.client.epochs.rotatedTo(self.repoId, removal) {
		return time.Time{}
	}
	seed := sha256.New()
	seed.Write(sidecarId.Bytes())
	seed.Write(refId.Bytes())
	seed.Write(binary.BigEndian.AppendUint64(nil, removal))
	// U[0, MapperSpread) from the seed's digest, the same on every tick of this device for this removal
	spread := time.Duration(binary.BigEndian.Uint64(seed.Sum(nil)) % uint64(max(1, int64(self.client.settings.MapperSpread))))
	dueBy := self.client.epochs.dueBy(self.repoId, epoch, removal, self.client.settings.PathEpochBatchedDelay)
	return dueBy.Add(-self.client.settings.MapperBatchedLead).Add(spread)
}

// A move of path in pNew: its new token path, its sources in the current epoch then each listed source at or above
// its born (0: every one), newest first, and its name sealed in pNew; the root's paths empty, with no sealed name.
func (self *EvsRepo) mapMove(ctx context.Context, keys *evsReadKeys, path *EvsIndexedPath, pNew uint64, current uint64, sources []uint64, tailOnly bool) (*protocol.EvsPathMove, error) {
	newPath, err := keys.tokenPathIn(ctx, path.Names, pNew)
	if err != nil {
		return nil, err
	}
	move := &protocol.EvsPathMove{NewTokenPath: newPath.Components()}
	epochs := []uint64{current}
	if !tailOnly {
		for _, source := range sources {
			if path.Born == 0 || path.Born <= source {
				epochs = append(epochs, source)
			}
		}
	}
	for _, epoch := range epochs {
		sourcePath, err := keys.tokenPathIn(ctx, path.Names, epoch)
		if err != nil {
			return nil, err
		}
		move.Sources = append(move.Sources, &protocol.EvsSourcePath{Epoch: epoch, TokenPath: sourcePath.Components()})
	}
	if len(path.Names) == 0 {
		return move, nil
	}
	manifest, err := keys.manifest(ctx, pNew)
	if err != nil {
		return nil, err
	}
	if move.SealedName, err = EvsNameSeal(manifest, newPath.Parent(), newPath.Last(), path.Names[len(path.Names)-1]); err != nil {
		return nil, err
	}
	return move, nil
}

// Builds the map on the index's head (see the file header's build row), its parts and job record on disk.
func (self *EvsRepo) buildMap(ctx context.Context, refId Id, head *EvsVerifiedHead, index EvsNameIndex, pNew uint64) (*EvsMapJob, error) {
	source, err := index.Head(ctx)
	if err != nil {
		return nil, err
	}
	if !evsSamePathEpoch(source.PathEpoch, head.Head.GetPathEpoch()) {
		return nil, fmt.Errorf("%w: an index on another epoch state", errEvsMapperWait)
	}
	keys := newEvsReadKeys(self)
	current := evsCurrentEpoch(source.PathEpoch)
	sources := evsSourceEpochs(source.PathEpoch)
	directory := evsMapJobDirectory(self.repoId, refId)
	settings := self.client.settings
	// a run holds no more than a part, nor than the build's budget (R-EVS-14)
	sorter := &evsMapSorter{
		repo: self, directory: directory,
		runByteCount: int(max(0, min(int64(settings.MapPartFillByteCount), settings.DeltaBaseMemoryByteCount))),
	}
	defer sorter.removeRuns()
	if err := index.Walk(ctx, func(path *EvsIndexedPath) error {
		move, err := self.mapMove(ctx, keys, path, pNew, current, sources, false)
		if err != nil {
			return err
		}
		return sorter.add(move)
	}); err != nil {
		return nil, err
	}
	if err := sorter.finish(); err != nil {
		return nil, err
	}
	// a part names how many parts the map has, so each is signed once the merge has closed them all
	parts, err := self.mapPartMoves(ctx, sorter)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, moves := range parts {
			moves.Close()
		}
	}()
	// the runs are spent: their disk goes before the parts take theirs
	sorter.removeRuns()
	hasher := NewEvsPathMapHasher()
	for k, moves := range parts {
		if err := self.writeMapPart(directory, refId, source, pNew, k+1, len(parts), moves, hasher); err != nil {
			return nil, err
		}
	}
	job := &EvsMapJob{
		PNew: pNew, SourceVersion: source.Version, SourceChain: hex.EncodeToString(source.Chain[:]), SourceEpoch: current,
		Sources: sources, PathMapSha256: hex.EncodeToString(hasher.Sum()), PartCount: len(parts),
		Uploaded: make([]bool, len(parts)), BuiltMs: self.client.clock.Now().UnixMilli(), State: evsMapJobUploading,
	}
	if err := self.saveMapJob(refId, job); err != nil {
		return nil, err
	}
	return job, nil
}

// The field numbers a part is written under in pieces, where proto.Marshal writes a message's fields in number order:
// EvsPathMap's moves, between its head's fields and its source's; Signed's body, its first; EvsPathMapRequest's part,
// its last. So the pieces are the bytes a whole marshal gives.
// Resolve the two path map fields at their uses so startup leaves the EVS file descriptor lazy.
var evsSignedBodyNumber = (&bridge.Signed{}).ProtoReflect().Descriptor().Fields().ByName("body").Number()

// The map's moves in order, closed into parts at MapPartFillByteCount (see the file header's build row): each part's
// moves as EvsPathMap's field bytes, in a Blob on disk from its first byte (owner decision 815). The caller closes them.
func (self *EvsRepo) mapPartMoves(ctx context.Context, sorter *evsMapSorter) ([]*Blob, error) {
	// the parts' one budget holds nothing in memory: a part kept there would wait beside each part signed before it,
	// which writeMapPart holds whole
	budget := NewBlobBudget(0)
	parts := []*Blob{}
	// the part being filled, nil before its first move
	var writer *BlobWriter
	keep := false
	defer func() {
		if writer != nil {
			writer.Abort()
		}
		if !keep {
			for _, moves := range parts {
				moves.Close()
			}
		}
	}()
	closePart := func() error {
		moves, err := writer.Blob()
		writer = nil
		if err != nil {
			return err
		}
		parts = append(parts, moves)
		return nil
	}
	partBytes := 0
	movesNumber := (&protocol.EvsPathMap{}).ProtoReflect().Descriptor().Fields().ByName("moves").Number()
	framing := []byte{}
	if err := sorter.merge(ctx, func(move []byte) error {
		size := len(move) + evsMapMoveFramingByteCount
		if writer != nil && self.client.settings.MapPartFillByteCount < partBytes+size {
			if err := closePart(); err != nil {
				return err
			}
		}
		if writer == nil {
			if DefaultEvsFormatSettings().PathMapMaxPartCount <= len(parts) {
				return fmt.Errorf("%w: a map past %d parts", ErrEvsWriteInvalid, DefaultEvsFormatSettings().PathMapMaxPartCount)
			}
			writer, partBytes = NewBlobWriter(self.client.args.Store, budget), 0
		}
		framing = protowire.AppendVarint(protowire.AppendTag(framing[:0], movesNumber, protowire.BytesType), uint64(len(move)))
		if _, err := writer.Write(framing); err != nil {
			return err
		}
		if _, err := writer.Write(move); err != nil {
			return err
		}
		partBytes += size
		return nil
	}); err != nil {
		return nil, err
	}
	if writer != nil {
		if err := closePart(); err != nil {
			return nil, err
		}
	}
	keep = true
	return parts, nil
}

// Signs part k of parts, its moves' field bytes in moves, and writes its signed bytes to part/<k>, hashed into hasher
// as they go. Its body, its head's fields and its source's around the moves, is read whole from the blob once, which
// is then closed: the one hold of a part, since Sign takes a body whole (EvsSignFunction). The Signed is written as its
// body's field, then its other fields as proto.Marshal writes them.
func (self *EvsRepo) writeMapPart(directory string, refId Id, source *EvsNameIndexHead, pNew uint64, k int, parts int, moves *Blob, hasher *EvsPathMapHasher) error {
	marshal := proto.MarshalOptions{Deterministic: true}
	head, err := marshal.Marshal(&protocol.EvsPathMap{
		RepoId: self.repoId.Bytes(), RefId: refId.Bytes(), PathEpoch: pNew, Part: uint32(k), Parts: uint32(parts),
	})
	if err != nil {
		return err
	}
	tail, err := marshal.Marshal(&protocol.EvsPathMap{SourceVersion: source.Version, SourceChain: source.Chain[:]})
	if err != nil {
		return err
	}
	body := make([]byte, len(head)+int(moves.Size())+len(tail))
	copy(body, head)
	if err := evsReadFull(moves, body[len(head):len(body)-len(tail)], 0); err != nil {
		return err
	}
	copy(body[len(body)-len(tail):], tail)
	moves.Close()
	signed, err := self.client.args.Sign("evs-path-epoch", bridge.SignedType_SIGNED_EVS_PATH_MAP, body, nil)
	if err != nil {
		return err
	}
	// the Signed's copy of the body goes: the file takes body itself, as the Signed's first field
	signed.Body = nil
	rest, err := marshal.Marshal(signed)
	if err != nil {
		return err
	}
	bodyField := protowire.AppendVarint(protowire.AppendTag(nil, evsSignedBodyNumber, protowire.BytesType), uint64(len(body)))
	if err := self.writeStoreFile(directory+"part/"+strconv.Itoa(k), bodyField, body, rest); err != nil {
		return err
	}
	hasher.addPieces(bodyField, body, rest)
	return nil
}

// Adds the next part's signed bytes in the pieces they are written in, in order, as Add adds them whole, so a part
// written in pieces is never joined to be hashed.
func (self *EvsPathMapHasher) addPieces(pieces ...[]byte) {
	for _, piece := range pieces {
		self.hash.Write(piece)
	}
	self.partCount += 1
}

// How many runs one merge reads at once; more are first merged this many at a time, each group into one run. A reader
// of a sealed run holds about 132 KiB, a sealed chunk and its plaintext (state_seal.go), so a merge holds about the
// build's 1 MiB whatever the map's size.
const evsMapMergeRunCount = 8

// A map's moves sorted by new token path on disk (see the file header's build row): moves gather in one buffer, each
// as a run holds it, until the next would pass runByteCount, then sort and go to run/<n> beside the job as u32 key
// length | key | u32 move length | move, each key the move's new token path's bytes; a merge reads at most
// evsMapMergeRunCount runs in step, a buffered reader each, merging more in passes first. Not safe for concurrent use.
type evsMapSorter struct {
	repo      *EvsRepo
	directory string
	// the most the moves held take, but for one move past it alone
	runByteCount int

	// the moves held, each as a run holds it, one after another, and where each starts
	held   []byte
	starts []int
	// the runs to merge, by number, and how many numbers were drawn
	runs     []int
	runCount int
}

// One move as a run holds it: its key and its bytes.
type evsMapSortedMove struct {
	key  []byte
	move []byte
}

// The bytes a move adds to a part beside its own: the field's tag and length.
const evsMapMoveFramingByteCount = 8

// Takes one move, writing the moves held as a run first when it would pass runByteCount.
func (self *evsMapSorter) add(move *protocol.EvsPathMove) error {
	moveBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(move)
	if err != nil {
		return err
	}
	key := EvsTokenPath(evsTokensOf(move.GetNewTokenPath())).Bytes()
	if 0 < len(self.starts) && self.runByteCount < len(self.held)+8+len(key)+len(moveBytes) {
		if err := self.flush(); err != nil {
			return err
		}
	}
	if self.held == nil {
		// one buffer for every run, which only a move past runByteCount alone grows
		self.held = make([]byte, 0, self.runByteCount)
	}
	self.starts = append(self.starts, len(self.held))
	self.held = binary.BigEndian.AppendUint32(self.held, uint32(len(key)))
	self.held = append(self.held, key...)
	self.held = binary.BigEndian.AppendUint32(self.held, uint32(len(moveBytes)))
	self.held = append(self.held, moveBytes...)
	return nil
}

// The key and the move of the record held at start.
func (self *evsMapSorter) heldAt(start int) ([]byte, []byte) {
	keyEnd := start + 4 + int(binary.BigEndian.Uint32(self.held[start:]))
	moveEnd := keyEnd + 4 + int(binary.BigEndian.Uint32(self.held[keyEnd:]))
	return self.held[start+4 : keyEnd], self.held[keyEnd+4 : moveEnd]
}

// Sorts the moves held and writes them as the next run, keeping the buffer for the run after it.
func (self *evsMapSorter) flush() error {
	if len(self.starts) == 0 {
		return nil
	}
	slices.SortFunc(self.starts, func(a int, b int) int {
		aKey, _ := self.heldAt(a)
		bKey, _ := self.heldAt(b)
		return bytes.Compare(aKey, bKey)
	})
	n, err := self.writeRun(func(out io.Writer) error {
		for _, start := range self.starts {
			key, move := self.heldAt(start)
			if err := evsMapWriteRecord(out, key, move); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	self.runs = append(self.runs, n)
	self.held, self.starts = self.held[:0], self.starts[:0]
	return nil
}

// Writes the moves still held as the last run and lets the buffer go before the merge.
func (self *evsMapSorter) finish() error {
	err := self.flush()
	self.held, self.starts = nil, nil
	return err
}

// Writes a new run, its records as write writes them to out, answering its number.
func (self *evsMapSorter) writeRun(write func(out io.Writer) error) (int, error) {
	n := self.runCount
	writer, err := self.repo.client.args.Store.Create(self.runName(n))
	if err != nil {
		return 0, err
	}
	defer writer.Close()
	buffered := bufio.NewWriter(writer)
	if err := write(buffered); err != nil {
		return 0, err
	}
	if err := buffered.Flush(); err != nil {
		return 0, err
	}
	if err := writer.Commit(); err != nil {
		return 0, err
	}
	self.runCount += 1
	return n, nil
}

// Writes one move as a run holds it: u32 key length | key | u32 move length | move.
func evsMapWriteRecord(out io.Writer, key []byte, move []byte) error {
	for _, field := range [][]byte{key, move} {
		length := binary.BigEndian.AppendUint32(nil, uint32(len(field)))
		if _, err := out.Write(length); err != nil {
			return err
		}
		if _, err := out.Write(field); err != nil {
			return err
		}
	}
	return nil
}

// Run n's file.
func (self *evsMapSorter) runName(n int) string {
	return self.directory + "run/" + strconv.Itoa(n)
}

// Removes every run, which the parts replace: each number drawn, whether or not a merge removed its run already.
func (self *evsMapSorter) removeRuns() {
	for n := range self.runCount {
		self.repo.client.args.Store.Remove(self.runName(n))
	}
	self.runs, self.runCount = nil, 0
}

// One run being merged: its reader and its next move.
type evsMapRunReader struct {
	reader *bufio.Reader
	closer io.Closer
	next   *evsMapSortedMove
}

// Reads the run's next move into next, nil at its end.
func (self *evsMapRunReader) advance() error {
	fields := [2][]byte{}
	for i := range fields {
		var length uint32
		if err := binary.Read(self.reader, binary.BigEndian, &length); err != nil {
			if i == 0 && errors.Is(err, io.EOF) {
				self.next = nil
				return nil
			}
			return fmt.Errorf("%w: a map run cut short", ErrSidecarStoreFailed)
		}
		if uint32(DefaultEvsFormatSettings().PathMapMaxByteCount) < length {
			return fmt.Errorf("%w: a map run's field of %d bytes", ErrSidecarStoreFailed, length)
		}
		fields[i] = make([]byte, length)
		if _, err := io.ReadFull(self.reader, fields[i]); err != nil {
			return fmt.Errorf("%w: a map run cut short", ErrSidecarStoreFailed)
		}
	}
	self.next = &evsMapSortedMove{key: fields[0], move: fields[1]}
	return nil
}

// The runs a merge reads, smallest next key first.
type evsMapRunHeap []*evsMapRunReader

// How many runs have a move left.
func (self evsMapRunHeap) Len() int {
	return len(self)
}

// Whether run i's next key sorts before run j's.
func (self evsMapRunHeap) Less(i int, j int) bool {
	return bytes.Compare(self[i].next.key, self[j].next.key) < 0
}

// Swaps runs i and j.
func (self evsMapRunHeap) Swap(i int, j int) {
	self[i], self[j] = self[j], self[i]
}

// Adds a run, as container/heap asks.
func (self *evsMapRunHeap) Push(item any) {
	*self = append(*self, item.(*evsMapRunReader))
}

// Takes the last run, as container/heap asks.
func (self *evsMapRunHeap) Pop() any {
	old := *self
	item := old[len(old)-1]
	*self = old[:len(old)-1]
	return item
}

// Visits every move in ascending key order, its bytes as add marshaled them, which hold until the next visit. The runs
// are first merged evsMapMergeRunCount at a time, each group into one new run and its own removed, until no more than
// that are left, which the visits read in step.
func (self *evsMapSorter) merge(ctx context.Context, visit func(move []byte) error) error {
	for evsMapMergeRunCount < len(self.runs) {
		merged := []int{}
		for start := 0; start < len(self.runs); start += evsMapMergeRunCount {
			group := self.runs[start:min(len(self.runs), start+evsMapMergeRunCount)]
			if len(group) == 1 {
				merged = append(merged, group[0])
				continue
			}
			n, err := self.writeRun(func(out io.Writer) error {
				return self.mergeRuns(ctx, group, func(sorted *evsMapSortedMove) error {
					return evsMapWriteRecord(out, sorted.key, sorted.move)
				})
			})
			if err != nil {
				return err
			}
			for _, spent := range group {
				self.repo.client.args.Store.Remove(self.runName(spent))
			}
			merged = append(merged, n)
		}
		self.runs = merged
	}
	return self.mergeRuns(ctx, self.runs, func(sorted *evsMapSortedMove) error {
		if err := proto.Unmarshal(sorted.move, &protocol.EvsPathMove{}); err != nil {
			return fmt.Errorf("%w: a map run's move does not parse", ErrSidecarStoreFailed)
		}
		return visit(sorted.move)
	})
}

// Visits every move of the runs numbered in ascending key order, reading them in step, a buffered reader each.
func (self *evsMapSorter) mergeRuns(ctx context.Context, runs []int, visit func(sorted *evsMapSortedMove) error) error {
	readers := evsMapRunHeap{}
	defer func() {
		for _, run := range readers {
			run.closer.Close()
		}
	}()
	for _, n := range runs {
		file, err := self.repo.client.args.Store.Open(self.runName(n))
		if err != nil {
			return err
		}
		run := &evsMapRunReader{reader: bufio.NewReader(file), closer: file}
		if err := run.advance(); err != nil {
			file.Close()
			return err
		}
		if run.next == nil {
			file.Close()
			continue
		}
		readers = append(readers, run)
	}
	heap.Init(&readers)
	for 0 < len(readers) {
		if err := ctx.Err(); err != nil {
			return err
		}
		run := readers[0]
		if err := visit(run.next); err != nil {
			return err
		}
		if err := run.advance(); err != nil {
			return err
		}
		if run.next == nil {
			heap.Pop(&readers)
			run.closer.Close()
			continue
		}
		heap.Fix(&readers, 0)
	}
	return nil
}

// The token paths of components that parse, as moves hold them.
func evsTokensOf(components [][]byte) []EvsToken {
	tokens := make([]EvsToken, 0, len(components))
	for _, component := range components {
		tokens = append(tokens, EvsToken(component))
	}
	return tokens
}

// Uploads every part not yet marked, from disk, MapUploadCount at once, marking each as it answers (see the file
// header's upload row). MAP_SOURCE, other bytes under a part's key, and another generation to seal under than the map's
// abandon the job, end the rest and answer errEvsMapAbandoned; any other failure ends the rest and answers it, the parts
// marked so far kept.
func (self *EvsRepo) uploadMap(ctx context.Context, refId Id, job *EvsMapJob) error {
	mapSha256, err := hex.DecodeString(job.PathMapSha256)
	if err != nil {
		return err
	}
	pending := []int{}
	for k := 1; k <= job.PartCount; k += 1 {
		if !job.Uploaded[k-1] {
			pending = append(pending, k)
		}
	}
	uploadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// marks a part, and writes the job, one at a time
	var markLock sync.Mutex
	var firstErr error
	abandoned := false
	fail := func(err error, abandon bool) {
		markLock.Lock()
		defer markLock.Unlock()
		if firstErr == nil {
			firstErr = err
		}
		abandoned = abandoned || abandon
		cancel()
	}
	work := make(chan int)
	wait := sync.WaitGroup{}
	for range max(1, min(self.client.settings.MapUploadCount, len(pending))) {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for k := range work {
				sealing, err := self.mapSealKey(uploadCtx)
				if err == nil && sealing.Generation() != job.PNew {
					err = errEvsMapAbandoned
				}
				if err == nil {
					err = self.uploadMapPart(uploadCtx, refId, mapSha256, k)
				}
				switch {
				case errors.Is(err, errEvsMapAbandoned), IsEvsMapSource(err):
					fail(err, true)
				case err != nil:
					fail(err, false)
				default:
					markLock.Lock()
					job.Uploaded[k-1] = true
					err := self.saveMapJob(refId, job)
					markLock.Unlock()
					if err != nil {
						fail(err, false)
					}
				}
			}
		}()
	}
	func() {
		defer close(work)
		for _, k := range pending {
			select {
			case work <- k:
			case <-uploadCtx.Done():
				return
			}
		}
	}()
	wait.Wait()
	if abandoned {
		if err := self.deleteMapJob(refId); err != nil {
			return err
		}
		return errEvsMapAbandoned
	}
	if firstErr != nil {
		return firstErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	job.State = evsMapJobCommitting
	return self.saveMapJob(refId, job)
}

// POST .../path-epoch {path_map_sha256, part}: part k as written to disk, retried as a push is. Its length is counted
// by a read through part/<k> first; then each attempt streams the request from the file afresh, as proto.Marshal
// writes it, so every attempt sends the same bytes and none holds the part whole (owner decision 815). A part that
// fails its seal, or is not its length, ends the call after that attempt (evs_http.go).
func (self *EvsRepo) uploadMapPart(ctx context.Context, refId Id, mapSha256 []byte, k int) error {
	name := evsMapJobDirectory(self.repoId, refId) + "part/" + strconv.Itoa(k)
	partByteCount, err := self.mapPartByteCount(name)
	if err != nil {
		return err
	}
	// the request's bytes before the part's: path_map_sha256's field, then the part's tag and length
	head, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsPathMapRequest{PathMapSha256: mapSha256})
	if err != nil {
		return err
	}
	partNumber := (&protocol.EvsPathMapRequest{}).ProtoReflect().Descriptor().Fields().ByName("part").Number()
	head = protowire.AppendVarint(protowire.AppendTag(head, partNumber, protowire.BytesType), uint64(partByteCount))
	store := self.client.args.Store
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/path-epoch",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/path-epoch",
		repoId: self.repoId,
		role:   evsScopeWrite,
		rawBody: &evsRawBody{byteCount: int64(len(head)) + partByteCount, contentType: evsHttpContentType, open: func() (io.ReadCloser, error) {
			part, err := store.Open(name)
			if err != nil {
				return nil, err
			}
			return &evsMapPartRequest{Reader: io.MultiReader(bytes.NewReader(head), part), part: part}, nil
		}},
	}
	return self.client.retryRefusingNothing(ctx, func() error { return self.client.http.callMessage(ctx, call, nil) })
}

// A part's request as one attempt reads it: the bytes before the part's, then the part from its file.
type evsMapPartRequest struct {
	io.Reader
	part io.Closer
}

// Closes the part's file.
func (self *evsMapPartRequest) Close() error {
	return self.part.Close()
}

// Commits the job by a PATH_EPOCH push on the head (see the file header's commit row).
func (self *EvsRepo) commitMap(ctx context.Context, refId Id, job *EvsMapJob, index EvsNameIndex) error {
	sourceChain, err := hex.DecodeString(job.SourceChain)
	if err != nil {
		return err
	}
	mapSha256, err := hex.DecodeString(job.PathMapSha256)
	if err != nil {
		return err
	}
	// a git-mode attempt that lost its tip takes the seal lease before the next one is sent
	leaseFirst := false
	for attempt := 0; ; attempt += 1 {
		answer, head, err := self.commitMapOnce(ctx, refId, job, index, mapSha256, sourceChain, leaseFirst)
		evsError, refused := EvsErrorOf(err)
		switch {
		case answer == evsMapCommitDone:
			return self.deleteMapJob(refId)
		case answer == evsMapCommitAbandon:
			return self.deleteMapJob(refId)
		case err == nil:
			return nil
		case !refused:
			return err
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH:
			// an epoch at or above p_new stands
			return self.deleteMapJob(refId)
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MAP_SOURCE:
			return self.deleteMapJob(refId)
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE:
			// a ref evs maps nothing on, an IMMUTABLE tag's: nothing more is mapped there through this generation
			mapper := self.client.mapper()
			func() {
				mapper.stateLock.Lock()
				defer mapper.stateLock.Unlock()
				key := evsRefKey{repoId: self.repoId, refId: refId}
				mapper.refusedThrough[key] = max(mapper.refusedThrough[key], job.PNew)
			}()
			return ErrEvsMapperNotEligible
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS:
			if job.PartsRetried {
				return self.deleteMapJob(refId)
			}
			job.PartsRetried = true
			job.Uploaded = make([]bool, job.PartCount)
			if err := self.uploadMap(ctx, refId, job); err != nil {
				return err
			}
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_EPOCH_SOURCES_FULL:
			return errEvsMapperWait
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_NON_FAST_FORWARD:
			// git mode: another push took the tip between the head read and the post
			leaseFirst = true
			if self.client.settings.PushRebuildCount <= attempt {
				return err
			}
		case evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED:
			// the next attempt asks EnsureWritable, whose newer generation abandons this map
			if self.client.settings.PushRebuildCount <= attempt {
				return err
			}
		case evsError.Status == http.StatusConflict && 0 < len(evsError.Paths):
			// creations after the map's base: a new head and tail; past MapTailRefusalCount and 10 min past due, the block
			job.TailRefusals += 1
			if err := self.saveMapJob(refId, job); err != nil {
				return err
			}
			var headEpoch *protocol.EvsPathEpoch
			if head != nil {
				headEpoch = head.Head.GetPathEpoch()
			}
			dueBy := self.client.epochs.dueBy(self.repoId, headEpoch, job.PNew, self.client.settings.PathEpochBatchedDelay)
			if self.client.settings.MapTailRefusalCount <= job.TailRefusals && !dueBy.IsZero() &&
				dueBy.Add(self.client.settings.MapBlockAfterDue).Before(self.client.clock.Now()) {
				if err := self.blockCreation(ctx, refId); err != nil {
					return err
				}
			}
			if self.client.settings.PushRebuildCount <= attempt {
				return err
			}
		default:
			return err
		}
	}
}

// What one PATH_EPOCH attempt settled beside evs's answer.
type evsMapCommitAnswer int

const (
	// evs answered, or failed to: the error says
	evsMapCommitAnswered evsMapCommitAnswer = iota
	// it committed
	evsMapCommitDone
	// the head's epoch moved past the job's source, or names are sealed under another generation now: abandoned
	evsMapCommitAbandon
)

// One PATH_EPOCH attempt on a freshly read head, under the index's publish lock when it holds one: the tail, the
// statement, the seal lease first on a git-mode ref when leaseFirst, and the post. The head it read goes back with
// the answer, nil only when reading it failed.
func (self *EvsRepo) commitMapOnce(ctx context.Context, refId Id, job *EvsMapJob, index EvsNameIndex, mapSha256 []byte, sourceChain []byte, leaseFirst bool) (evsMapCommitAnswer, *EvsVerifiedHead, error) {
	if publisher, ok := index.(EvsNameIndexPublisher); ok {
		release, err := publisher.LockPublish(ctx)
		if err != nil {
			return evsMapCommitAnswered, nil, err
		}
		defer release()
	}
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil {
		return evsMapCommitAnswered, nil, err
	}
	answer, err := self.postMapCommit(ctx, refId, job, index, mapSha256, sourceChain, leaseFirst, head)
	return answer, head, err
}

// The attempt of commitMapOnce on head.
func (self *EvsRepo) postMapCommit(ctx context.Context, refId Id, job *EvsMapJob, index EvsNameIndex, mapSha256 []byte, sourceChain []byte, leaseFirst bool, head *EvsVerifiedHead) (evsMapCommitAnswer, error) {
	if evsCurrentEpoch(head.Head.GetPathEpoch()) != job.SourceEpoch {
		return evsMapCommitAbandon, nil
	}
	var err error
	var created []*EvsIndexedPath
	if listed, ok := index.(*evsListedNameIndex); ok && len(sourceChain) == sha256.Size {
		// the listed index walks from the map's source, whose chain the job holds
		created, err = listed.createdAfterFrom(ctx, job.SourceVersion, [sha256.Size]byte(sourceChain))
	} else {
		created, err = index.CreatedAfter(ctx, job.SourceVersion)
	}
	if err != nil {
		return evsMapCommitAnswered, err
	}
	// asked once the names are read: what a newer generation's writer created is never sealed under the map's
	repoKey, err := self.mapSealKey(ctx)
	if err != nil {
		return evsMapCommitAnswered, err
	}
	if repoKey.Generation() != job.PNew {
		return evsMapCommitAbandon, nil
	}
	keys := newEvsReadKeys(self)
	moves := []*protocol.EvsPathMove{}
	for _, path := range created {
		move, err := self.mapMove(ctx, keys, path, job.PNew, job.SourceEpoch, nil, true)
		if err != nil {
			return evsMapCommitAnswered, err
		}
		moves = append(moves, move)
	}
	// ascending by new token path, as a map's moves are (EVS-FORMAT.md's path epochs)
	slices.SortStableFunc(moves, func(a *protocol.EvsPathMove, b *protocol.EvsPathMove) int {
		return slices.CompareFunc(a.GetNewTokenPath(), b.GetNewTokenPath(), bytes.Compare)
	})
	tail := [][]byte{}
	for _, move := range moves {
		moveBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(move)
		if err != nil {
			return evsMapCommitAnswered, err
		}
		tail = append(tail, moveBytes)
	}
	manifest, err := NewEvsManifestKey(repoKey)
	if err != nil {
		return evsMapCommitAnswered, err
	}
	metadata, err := EvsSealMetadata(manifest, &protocol.EvsSealedMetadata{Provenance: &protocol.EvsProvenance{}})
	if err != nil {
		return evsMapCommitAnswered, err
	}
	identity, config, err := self.mapperWriter(ctx)
	if err != nil {
		return evsMapCommitAnswered, err
	}
	pushId := NewEvsPushId()
	plan := &EvsPushPlan{
		RepoId: self.repoId, RefId: refId, RefKind: head.Head.GetRefKind(), RefMode: head.Head.GetRefMode(),
		PushId: pushId, BaseVersion: head.Version, BaseChain: head.Chain, Generation: repoKey.Generation(),
		GroupId: repoKey.GroupId(), GenerationCommitment: repoKey.Commitment(), PathEpoch: job.PNew, Auth: config.Pin(),
		SignerSidecarId: identity.SidecarId, ClientId: identity.ClientId, TimeMs: self.client.clock.Now().UnixMilli(),
		Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), PathMapSha256: mapSha256,
		MapSourceVersion: job.SourceVersion, MapSourceChain: sourceChain, SealedMetadata: metadata, TailMoves: tail,
	}
	if owner := head.Head.GetOwnerSidecarId(); 0 < len(owner) {
		ownerId, err := IdFromBytes(owner)
		if err != nil {
			return evsMapCommitAnswered, err
		}
		plan.OwnerSidecarId = &ownerId
	}
	// a tail of some thousand creations passes one part, and the push goes in parts as any other does, its moves the
	// parts' slices (§11.6's tail row: a creation costs a longer tail, never a fresh map)
	built, err := NewEvsStatementBuilder(self.client.args.Sign).
		spillingTo(self.client.args.Store, self.client.newBlobBudget()).Build(plan)
	if err != nil {
		return evsMapCommitAnswered, err
	}
	attempt := &evsPushAttempt{
		pushId: pushId, refId: refId, refMode: head.Head.GetRefMode(), baseVersion: head.Version, scope: evsScopeWrite,
		built: built, partReceipts: make([][]*protocol.EvsUploadReceipt, len(built.Parts)), partStaged: make([][]byte, len(built.Parts)),
	}
	defer attempt.close()
	if leaseFirst && attempt.refMode == protocol.EvsRefMode_EVS_REF_GIT && len(built.Parts) == 0 {
		// the tip is this push's until it seals or the lease ends: a commit landing first answers the lease 409
		// NON_FAST_FORWARD, and the next attempt reads the head again. A push in parts takes its own (evs_push_parts.go)
		if err := self.takeLease(ctx, attempt); err != nil {
			return evsMapCommitAnswered, err
		}
	}
	if _, err := self.sendPush(ctx, attempt); err != nil {
		return evsMapCommitAnswered, err
	}
	return evsMapCommitDone, nil
}

// POST .../path-epoch/block {ref_id, ms: MapBlockDuration's, 120,000}: creation stops on the ref while the mapper
// commits.
func (self *EvsRepo) blockCreation(ctx context.Context, refId Id) error {
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/path-epoch/block",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/path-epoch/block",
		repoId: self.repoId,
		role:   evsScopeWrite,
		body:   &protocol.EvsPathEpochBlockRequest{RefId: refId.Bytes(), Ms: uint32(self.client.settings.MapBlockDuration.Milliseconds())},
	}
	return self.client.retryRefusingNothing(ctx, func() error { return self.client.http.callMessage(ctx, call, nil) })
}
