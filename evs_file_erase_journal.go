//go:build !ios_extension

// The file erasures this device began and has not finished (§11.12's file and reconcile rows; STORE-4;
// evs_file_erase.go): a file whose removal committed and whose content still stands is listed nowhere by evs, so the
// device that erased it keeps what the person confirmed and carries it on, at its next start and until it is done.
//
//	kept     file-erases/<record id> in the evs component's sealed directory, one an erasure, from before the path's
//	         removal until its content is gone and, on the keys route, its search index rewritten. The record's id is
//	         random, since the erasure's own id is drawn from the path and a file's name in the store is not sealed
//	due      at once where a run was cut off, else FileEraseRetryInterval after a try that failed, doubling to
//	         FileEraseRetryMaxWait, or when an index rewrite's own wait ends; at once too where the clock was set back
//	         since the wait was set, which it would otherwise wait out. One erasure runs at a time on a client, a
//	         person's and a carried one alike
//	judged   a try reads who may erase and what stands again, as the person's own act does. It goes on only with what
//	         they confirmed: the same newest version, removed. Where the path never came off, nothing was done and the
//	         record goes, once a removal still on its way must have landed
//	held     a try that finds the file written again, the repo locked, or this device no longer its admin holds the
//	         record, listed stalled: the person looks again and erases the path again, or leaves it. Rights given back
//	         resume nothing. The record goes once a later erasure of the path, any device's, took its versions, which the
//	         loop looks for at each pass, FileEraseRetryMaxWait apart where nothing else is due, whoever may erase there.
//	         A pass that could not read the path is made again after FileEraseRetryInterval, but not where this device may
//	         no longer read it (fileEraseReadRefused): that answer stands until its access is given back
//	erased   once the erasure's ERASE committed, what is left follows from the record and that ERASE alone, and a file or
//	         a directory at the path since holds back nothing, a lock or a lost right only while it lasts. A try names
//	         the ERASE's keys to evs again, clears the search index of the erased versions and says the erasure complete
//	         (fileEraseCarryOn), which every device lists as unfinished until then. It touches nothing of what stands at
//	         the path. Without the right, the record goes once another device completed the erasure
//	earlier  an erasure takes the path's earlier versions with it, so once it ends the records of their erasures go,
//	         but one whose own ERASE committed, which its own try ends. Where another device began that one and evs
//	         still lists it unfinished, this device keeps a record of it too, so it ends though that device is gone
//	unlisted a record goes only once the search index's erasure set lists nothing of an erasure that no ERASE of its own
//	         ends, since a later erasure, a drop or a purge took its content: only an ERASE that says it complete lets a
//	         later CUT drop it (IndexEraser.Unlist). While the repo is locked the record waits, held. On a device without
//	         the right it stays listed
//	stalled  so it does where a person lists the repo's erasures here, this device may erase there, and evs shows one
//	         with no ERASE for ErasureStallAfter: nobody need erase the file at the path since, which its own words would
//	         have them do, and nobody can where a later erasure of the path is complete (fileEraseTakeUp). It is
//	         measured by the versions it took; under a directory that stands at the path since, where evs shows none of
//	         them, by the largest file that could have been erased
//	listed   Erasures shows a record evs lists no erasure for yet as waiting with its next try, and as stalled once
//	         held or on a client that runs no tries (ResumeFileErasures' callers). One evs calls stalled for its age, or
//	         done by an ERASE whose slots this device does not know rewritten, waits too while this device carries it on
//
// A client with no store keeps none, and the same path erased again finishes the erasure as before. Paths are in the
// sealed record alone, never in a log (I-13). On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The store's directory of records.
const evsFileEraseDirectory = "file-erases/"

// One erasure begun on this device.
type evsFileEraseRecord struct {
	recordId Id
	repoId   Id
	refId    Id
	refName  []byte
	path     string
	// The newest version with content, as the person was shown it.
	version uint64
	// The greatest padded size of the versions with content, which bounds the search documents cut.
	paddedSize uint64
	route      EvsFileEraseRoute
	begunAt    time.Time
	// When a try may go on, and how many failed since the last that moved it.
	nextTry  time.Time
	tryCount int
	// When nextTry was set, zero in an older build's record: later than now, the clock was set back since.
	setAt time.Time
	held  bool
	// The records of the path's earlier erasures whose versions this one takes with it.
	earlier []Id
	// It ended in the pass that read it.
	gone bool
}

// Whether a try may go on now.
func (self *evsFileEraseRecord) due(now time.Time) bool {
	return !now.Before(self.nextTry) || now.Before(self.setAt)
}

// The id evs lists the erasure under.
func (self *evsFileEraseRecord) erasureId() Id {
	return evsFileErasureId(self.repoId, self.refId, self.path, self.version)
}

// The path as the person confirmed it, from the record alone: its newest version then, and no key.
func (self *evsFileEraseRecord) target() *evsFileEraseTarget {
	version := &EvsHistoryVersion{Version: self.version, paddedSize: self.paddedSize}
	return &evsFileEraseTarget{
		refName: self.refName, refId: self.refId, path: self.path, route: self.route, version: version, versions: []*EvsHistoryVersion{version},
	}
}

// A record as its file holds it.
type evsFileEraseFile struct {
	RepoId     string `json:"repo_id"`
	RefId      string `json:"ref_id"`
	RefName    []byte `json:"ref_name"`
	Path       string `json:"path"`
	Version    uint64 `json:"version"`
	PaddedSize uint64 `json:"padded_size,omitempty"`
	Route      string `json:"route"`
	BegunAtMs  int64  `json:"begun_at_ms"`
	NextTryMs  int64  `json:"next_try_ms"`
	TryCount   int    `json:"try_count,omitempty"`
	SetAtMs    int64  `json:"set_at_ms,omitempty"`
	Held       bool   `json:"held,omitempty"`
	Earlier    []Id   `json:"earlier,omitempty"`
}

// The client's records.
type evsFileEraseJournal struct {
	// Nil keeps none.
	store    SidecarStore
	settings *EvsSettings
	clock    Clock
	log      Logger

	// held by the one erasure running
	turn chan struct{}
	// a person's act left a record, which the running loop may not wait for yet
	wake chan struct{}

	stateLock sync.Mutex
	// the loops running (runFileErasures), one a generation
	runCount int
}

// The client's journal, made on first use.
func (self *EvsClient) fileEraseJournal() *evsFileEraseJournal {
	drops := self.dropClient()
	drops.stateLock.Lock()
	defer drops.stateLock.Unlock()
	if drops.fileEraseJournal == nil {
		drops.fileEraseJournal = &evsFileEraseJournal{
			store: self.args.Store, settings: self.settings, clock: self.clock, log: self.log,
			turn: make(chan struct{}, 1), wake: make(chan struct{}, 1),
		}
	}
	return drops.fileEraseJournal
}

// Waits for the client's running erasure to end and takes its turn, which the caller ends with the function answered.
func (self *evsFileEraseJournal) take(ctx context.Context) (func(), error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case self.turn <- struct{}{}:
		return func() { <-self.turn }, nil
	}
}

// Whether a loop on this client makes the tries.
func (self *evsFileEraseJournal) running() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < self.runCount
}

// Counts a loop in or out.
func (self *evsFileEraseJournal) run(change int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runCount += change
}

// The records, by file name. One that does not read back is left and says nothing.
func (self *evsFileEraseJournal) records() ([]*evsFileEraseRecord, error) {
	if self.store == nil {
		return nil, nil
	}
	entries, err := self.store.List(evsFileEraseDirectory)
	if err != nil {
		return nil, err
	}
	records := []*evsFileEraseRecord{}
	for _, entry := range entries {
		record, err := self.read(entry.Name)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
			// it ended since the listing
		case err != nil:
			self.log.Warningf("[evs]a file erasure's record was not read: %s", err)
		default:
			records = append(records, record)
		}
	}
	return records, nil
}

// One record's file.
func (self *evsFileEraseJournal) read(name string) (*evsFileEraseRecord, error) {
	recordId, err := ParseId(strings.TrimPrefix(name, evsFileEraseDirectory))
	if err != nil {
		return nil, err
	}
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	file := &evsFileEraseFile{}
	if err := json.Unmarshal(data, file); err != nil {
		return nil, err
	}
	record := &evsFileEraseRecord{
		recordId: recordId, refName: file.RefName, path: file.Path, version: file.Version, route: EvsFileEraseRoute(file.Route),
		begunAt: time.UnixMilli(file.BegunAtMs), nextTry: time.UnixMilli(file.NextTryMs), tryCount: file.TryCount, held: file.Held,
		paddedSize: file.PaddedSize, earlier: file.Earlier, setAt: time.UnixMilli(file.SetAtMs),
	}
	if record.repoId, err = ParseId(file.RepoId); err != nil {
		return nil, err
	}
	if record.refId, err = ParseId(file.RefId); err != nil {
		return nil, err
	}
	return record, nil
}

// Replaces the record's file, durably.
func (self *evsFileEraseJournal) write(record *evsFileEraseRecord) error {
	if self.store == nil {
		return nil
	}
	data, err := json.Marshal(&evsFileEraseFile{
		RepoId: record.repoId.String(), RefId: record.refId.String(), RefName: record.refName, Path: record.path,
		Version: record.version, PaddedSize: record.paddedSize, Route: string(record.route), BegunAtMs: record.begunAt.UnixMilli(),
		NextTryMs: record.nextTry.UnixMilli(), TryCount: record.tryCount, Held: record.held, Earlier: record.earlier,
		SetAtMs: record.setAt.UnixMilli(),
	})
	if err != nil {
		return err
	}
	writer, err := self.store.Create(evsFileEraseDirectory + record.recordId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Records the erasure of target, before anything of it runs: due at once, so a start after a kill carries it on. The
// record of an erasure cut off before is the same one.
func (self *evsFileEraseJournal) begin(repoId Id, target *evsFileEraseTarget) (*evsFileEraseRecord, error) {
	records, err := self.records()
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	record := &evsFileEraseRecord{
		recordId: NewId(), repoId: repoId, refId: target.refId, refName: target.refName, path: target.path,
		version: target.version.Version, paddedSize: target.paddedSize(), route: target.route,
	}
	for _, earlier := range records {
		switch {
		case earlier.erasureId() == record.erasureId():
			record.recordId = earlier.recordId
		case earlier.repoId == record.repoId && earlier.refId == record.refId && earlier.path == record.path &&
			slices.ContainsFunc(target.versions, func(version *EvsHistoryVersion) bool {
				return !version.Removed && version.Version == earlier.version
			}):
			record.earlier = append(record.earlier, earlier.recordId)
		}
	}
	record.begunAt, record.nextTry, record.setAt = now, now, now
	return record, self.write(record)
}

// Records the erasures of target's path that evs lists unfinished and this device has no record of, each for its own try:
// the device that began it may be gone. target's versions hold theirs.
func (self *evsFileEraseJournal) adopt(repoId Id, target *evsFileEraseTarget, unfinished []*evsFileEraseNote) error {
	records, err := self.records()
	if err != nil {
		return err
	}
	kept := map[Id]bool{}
	for _, record := range records {
		kept[record.erasureId()] = true
	}
	now := self.clock.Now()
	for _, note := range unfinished {
		record := &evsFileEraseRecord{
			recordId: NewId(), repoId: repoId, refId: target.refId, refName: target.refName, path: target.path,
			version: note.version, paddedSize: target.paddedSizeThrough(note.version), route: target.route,
			begunAt: now, nextTry: now, setAt: now,
		}
		if note.refId != target.refId || note.path != target.path || kept[record.erasureId()] {
			continue
		}
		if err := self.write(record); err != nil {
			return err
		}
		self.changed()
	}
	return nil
}

// Takes the record away: its erasure ended, or never began.
func (self *evsFileEraseJournal) forget(record *evsFileEraseRecord) {
	record.gone = true
	if self.store == nil {
		return
	}
	if err := self.store.Remove(evsFileEraseDirectory + record.recordId.String()); err != nil {
		// the next try finds the file erased and drops it
		self.log.Warningf("[evs]a finished file erasure's record stays: %s", err)
	}
}

// Leaves the record for a try at next, or, where next is zero, for one after a failure's wait.
func (self *evsFileEraseJournal) later(record *evsFileEraseRecord, next time.Time) {
	if next.IsZero() {
		wait := self.settings.FileEraseRetryInterval
		for i := 0; i < record.tryCount && wait < self.settings.FileEraseRetryMaxWait; i += 1 {
			wait *= 2
		}
		record.tryCount += 1
		record.nextTry = self.clock.Now().Add(min(wait, max(self.settings.FileEraseRetryInterval, self.settings.FileEraseRetryMaxWait)))
	} else {
		record.tryCount, record.nextTry = 0, next
	}
	record.setAt = self.clock.Now()
	if err := self.write(record); err != nil {
		self.log.Warningf("[evs]a file erasure's next try was not kept: %s", err)
	}
}

// Has the running loop read the records again: a person's act left one.
func (self *evsFileEraseJournal) changed() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Holds the record for the person: see the file header.
func (self *evsFileEraseJournal) hold(record *evsFileEraseRecord) {
	record.held = true
	if err := self.write(record); err != nil {
		self.log.Warningf("[evs]a held file erasure was not kept: %s", err)
	}
}

// Whether err ends the tries until the person erases the path again.
func evsFileEraseHeld(err error) bool {
	for _, held := range []error{
		ErrEvsDropRefused, ErrEvsFileErasePath, ErrEvsFileEraseStale, ErrEvsFileEraseTooLarge, ErrEvsPathAbsent,
	} {
		if errors.Is(err, held) {
			return true
		}
	}
	return false
}

// This device's erasures of repoId that evs may not list yet, each waiting or stalled: see the file header's listed row.
// Those in listed are given their next try there and left out. mayErase says that this device may erase in the repo now,
// and unproven names those done by an ERASE of keys, not by a completion.
func (self *evsFileEraseJournal) listed(repoId Id, eraserId Id, listed []*SidecarErasure, mayErase bool, unproven map[Id]bool) ([]*SidecarErasure, error) {
	records, err := self.records()
	if err != nil {
		return nil, err
	}
	running := self.running()
	byId := map[Id]*SidecarErasure{}
	for _, erasure := range listed {
		byId[erasure.ErasureId] = erasure
	}
	begun := []*SidecarErasure{}
	for _, record := range records {
		if record.repoId != repoId {
			continue
		}
		erasure := byId[record.erasureId()]
		goesOn := mayErase && running && !record.held
		switch {
		case erasure == nil:
			erasure = &SidecarErasure{ErasureId: record.erasureId(), Path: record.path, EraserSidecarId: eraserId, State: SidecarErasureWaiting}
			begun = append(begun, erasure)
		case erasure.State == SidecarErasureDone && !(goesOn && unproven[erasure.ErasureId]):
			continue
		case erasure.State != SidecarErasureRewriting && goesOn:
			erasure.State = SidecarErasureWaiting
		}
		if record.held || !running {
			erasure.State = SidecarErasureStalled
		} else {
			erasure.NextTry = record.nextTry
		}
	}
	return begun, nil
}

// Carries on every erasure of this device that is due, answering when the next is, zero for none. A device whose
// composition attaches an EvsComponent runs it by itself (runFileErasures); a client on its own calls it.
func (self *EvsClient) ResumeFileErasures(ctx context.Context) (time.Time, error) {
	next, _, err := self.resumeFileErasures(ctx)
	return next, err
}

// ResumeFileErasures, and whether a record stays held, which only another pass judges again.
func (self *EvsClient) resumeFileErasures(ctx context.Context) (time.Time, bool, error) {
	journal := self.fileEraseJournal()
	next, held := time.Time{}, false
	if journal.store == nil {
		return next, held, nil
	}
	release, err := journal.take(ctx)
	if err != nil {
		return next, held, err
	}
	defer release()
	records, err := journal.records()
	if err != nil {
		return next, held, err
	}
	for _, record := range records {
		unjudged := false
		if record.held {
			repo := self.Repo(record.repoId)
			if err := repo.resumeHeldFileErase(ctx, record); err != nil {
				self.log.Warningf("[evs]a held file erasure was not judged: %s", err)
				if !repo.fileEraseReadRefused(err) {
					record.nextTry, unjudged = self.clock.Now().Add(self.settings.FileEraseRetryInterval), true
				}
			}
		} else if record.due(self.clock.Now()) {
			self.Repo(record.repoId).resumeFileErase(ctx, record)
		}
		if err := ctx.Err(); err != nil {
			return time.Time{}, false, err
		}
		held = held || (record.held && !record.gone)
		if !record.gone && (!record.held || unjudged) && (next.IsZero() || record.nextTry.Before(next)) {
			next = record.nextTry
		}
	}
	return next, held, nil
}

// Judges a held record again: see the file header's held and erased rows. One whose content a later erasure took goes, and
// one whose own ERASE committed, which only an older build held, is carried on.
func (self *EvsRepo) resumeHeldFileErase(ctx context.Context, record *evsFileEraseRecord) error {
	erases, locked := false, false
	if record.route == EvsFileEraseKeys {
		_, refId, err := self.fileEraseRef(ctx, record.refName, record.path)
		if err != nil && !evsFileEraseHeld(err) {
			return err
		}
		erases, locked = err == nil && refId == record.refId, errors.Is(err, errEvsDropLocked)
		if err == nil {
			committed, err := self.fileEraseCommitted(ctx, record.erasureId())
			if err != nil {
				return err
			}
			if committed.erase != nil && refId == record.refId {
				record.held = false
				self.resumeFileEraseKeys(ctx, record, committed)
				return nil
			}
		}
	}
	taken, err := self.fileEraseTaken(ctx, record)
	if err != nil || !taken {
		return err
	}
	if locked {
		// a lock ends, as it may have by now, and nobody else takes the erasure off the search index's set
		return nil
	}
	if erases {
		if err := self.fileEraseUnlist(ctx, record.target(), record.erasureId()); err != nil {
			return err
		}
	}
	self.fileEraseForget(record)
	return nil
}

// Whether err, which kept a held record from being judged, says that this device may not read the path: its newest
// verified state no longer holds the repo, evs or the token exchange refused it for good, or the repo was deleted. A state
// not loaded yet, and no answer, say nothing, nor does what stands only for now: a repo on its way to another store or not
// placed in this one yet, or an answer that is none of evs's.
func (self *EvsRepo) fileEraseReadRefused(err error) bool {
	if state, stateErr := self.client.verifier.config(); stateErr == nil && state.Repo(self.repoId) == nil {
		return true
	}
	if refused, _ := evsLeaseRefusalOf(err); !refused || errors.Is(err, ErrEvsReplyInvalid) {
		return false
	}
	evsError, ok := EvsErrorOf(err)
	if !ok || errors.Is(err, ErrEvsUnauthorized) {
		return true
	}
	switch evsError.Code {
	case protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING:
		return true
	}
	return false
}

// Takes away the record of an erasure whose content is gone, and says so.
func (self *EvsRepo) fileEraseForget(record *evsFileEraseRecord) {
	self.client.fileEraseJournal().forget(record)
	self.fileEraseEvent(&SidecarErasure{ErasureId: record.erasureId(), State: SidecarErasureDone})
}

// Whether the versions record's erasure was to destroy went with a later erasure of the path, whatever stands there now
// and whoever may erase it.
func (self *EvsRepo) fileEraseTaken(ctx context.Context, record *evsFileEraseRecord) (bool, error) {
	target, err := self.fileEraseReadTarget(ctx, record.refName, record.path)
	switch {
	case errors.Is(err, ErrEvsFileErased):
		return true, nil
	case evsFileEraseHeld(err):
		return false, nil
	case err != nil:
		return false, err
	case target.refId != record.refId || target.route != record.route:
		return false, nil
	}
	committed := &evsFileEraseCommitted{}
	if record.route == EvsFileEraseKeys {
		if committed, err = self.fileEraseCommitted(ctx, record.erasureId()); err != nil {
			return false, err
		}
	}
	taken := false
	for _, version := range target.versions {
		if version.Removed || record.version < version.Version {
			continue
		}
		if evsFileEraseStands(version) && (record.route == EvsFileEraseHistory || slices.ContainsFunc(version.SlotIds, func(slotId Id) bool {
			return !committed.others[EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex}]
		})) {
			return false, nil
		}
		taken = taken || version.Version == record.version
	}
	return taken, nil
}

// One try of a recorded erasure: see the file header's judged, held and erased rows.
func (self *EvsRepo) resumeFileErase(ctx context.Context, record *evsFileEraseRecord) {
	journal := self.client.fileEraseJournal()
	hold := func() {
		journal.hold(record)
		self.fileEraseEvent(&SidecarErasure{ErasureId: record.erasureId(), State: SidecarErasureStalled})
	}
	later := func(err error) {
		if ctx.Err() == nil {
			// the record of a try cut off is due already
			self.client.log.Warningf("[evs]a file erasure was not carried on: %s", err)
			journal.later(record, time.Time{})
		}
	}
	refId := Id{}
	if record.route == EvsFileEraseKeys {
		_, foundId, err := self.fileEraseRef(ctx, record.refName, record.path)
		refId = foundId
		refused := evsFileEraseHeld(err)
		if err != nil && !refused {
			later(err)
			return
		}
		committed, readErr := self.fileEraseCommitted(ctx, record.erasureId())
		switch {
		case readErr != nil:
			if !refused {
				later(readErr)
				return
			}
		case committed.erase != nil && refused:
			if committed.complete {
				// another device ended it, and this one can do no more
				self.fileEraseForget(record)
			} else {
				later(err)
			}
			return
		case committed.erase != nil && refId == record.refId:
			self.resumeFileEraseKeys(ctx, record, committed)
			return
		}
		if refused {
			// held by that answer, though a lock may have ended since: a record that went on from here would go with its
			// erasure still in the search index's set
			hold()
			return
		}
	}
	target, err := self.fileEraseTarget(ctx, record.refName, record.path)
	switch {
	case ctx.Err() != nil:
		return
	case errors.Is(err, ErrEvsFileErased):
		if refId == record.refId {
			if err := self.fileEraseUnlist(ctx, record.target(), record.erasureId()); err != nil {
				later(err)
				return
			}
		}
		self.fileEraseForget(record)
		return
	case evsFileEraseHeld(err):
		hold()
		return
	case err != nil:
		later(err)
		return
	case target.refId != record.refId || target.route != record.route || target.version.Version != record.version:
		taken, err := self.fileEraseTaken(ctx, record)
		if err == nil && taken && refId == record.refId {
			err = self.fileEraseUnlist(ctx, record.target(), record.erasureId())
		}
		switch {
		case err != nil:
			later(err)
		case taken:
			self.fileEraseForget(record)
		default:
			hold()
		}
		return
	case !target.removed():
		if now := self.client.clock.Now(); now.Before(record.begunAt) {
			// the clock was set back since
			record.begunAt = now
		}
		if settled := record.begunAt.Add(self.client.settings.FileEraseRetryInterval); self.client.clock.Now().Before(settled) {
			journal.later(record, settled)
		} else {
			journal.forget(record)
		}
		return
	}
	if _, err := self.fileEraseDestroy(ctx, target, target.versions[0].CommitVersion, record); err != nil && ctx.Err() == nil {
		self.client.log.Warningf("[evs]a file erasure was not carried on: %s", err)
	}
}

// One try of what an erasure's committed ERASE left to do: see the file header's erased row. One that fails is made again
// later.
func (self *EvsRepo) resumeFileEraseKeys(ctx context.Context, record *evsFileEraseRecord, committed *evsFileEraseCommitted) {
	erased, err := self.fileEraseCarryOn(ctx, record.target(), record.erasureId(), committed)
	switch {
	case ctx.Err() != nil:
		// the record is due already
	case err != nil:
		self.client.log.Warningf("[evs]a file erasure whose ERASE committed was not carried on: %s", err)
		self.client.fileEraseJournal().later(record, time.Time{})
	default:
		self.fileEraseSettle(ctx, record, erased)
	}
}

// Takes up the file erasures of notes, which evs lists unfinished with no ERASE for ErasureStallAfter: see the file
// header's stalled row. One whose erased versions this device cannot read whole now stays stalled, for the next listing.
func (self *EvsRepo) fileEraseTakeUp(ctx context.Context, notes []*evsFileEraseNote) error {
	journal := self.client.fileEraseJournal()
	records, err := journal.records()
	if err != nil {
		return err
	}
	kept := map[Id]bool{}
	for _, record := range records {
		kept[record.erasureId()] = true
	}
	for _, note := range notes {
		if kept[evsFileErasureId(self.repoId, note.refId, note.path, note.version)] {
			continue
		}
		target := &evsFileEraseTarget{refId: note.refId, path: note.path, route: EvsFileEraseKeys}
		if target.refName, err = self.prefixRefName(ctx, note.refId); err != nil {
			self.client.log.Warningf("[evs]the ref of a stalled file erasure was not read: %s", err)
			continue
		}
		// from the erased version down, all of them or none: a size too small would leave documents in the search index
		// of an erasure that then reads complete
		target.versions, err = self.erasureVersionsThrough(ctx, target.refName, note.path, note.version)
		if errors.Is(err, errEvsVersionsUnderDirectory) {
			// not read for as long as the directory stands, so every document the erased file can have had is cut
			target.versions, err = []*EvsHistoryVersion{{Version: note.version, paddedSize: self.fileEraseMaxPaddedSize()}}, nil
		}
		if err != nil {
			self.client.log.Warningf("[evs]the path of a stalled file erasure was not read: %s", err)
			continue
		}
		if err := journal.adopt(self.repoId, target, []*evsFileEraseNote{note}); err != nil {
			return err
		}
	}
	return nil
}

// Takes away the record of an erasure that ended, and those of the path's earlier ones whose versions went with it. One
// whose own ERASE committed stays, since evs lists it until it is complete too, and its own try ends it.
func (self *EvsRepo) fileEraseFinish(ctx context.Context, record *evsFileEraseRecord) {
	journal := self.client.fileEraseJournal()
	journal.forget(record)
	if len(record.earlier) == 0 {
		return
	}
	records, err := journal.records()
	if err != nil {
		self.client.log.Warningf("[evs]a path's earlier file erasures were not read: %s", err)
		return
	}
	for _, earlier := range records {
		if !slices.Contains(record.earlier, earlier.recordId) {
			continue
		}
		if earlier.route == EvsFileEraseKeys {
			if committed, err := self.fileEraseCommitted(ctx, earlier.erasureId()); err != nil || committed.erase != nil {
				continue
			}
			if err := self.fileEraseUnlist(ctx, earlier.target(), earlier.erasureId()); err != nil {
				// its own try ends it
				self.client.log.Warningf("[evs]a path's earlier file erasure stays: %s", err)
				continue
			}
		}
		journal.forget(earlier)
	}
}

// Carries this device's erasures on until ctx ends, at once and then as each is due. It asks the clock for nothing
// while none is recorded.
func (self *EvsClient) runFileErasures(ctx context.Context) {
	journal := self.fileEraseJournal()
	if journal.store == nil || self.settings.FileEraseRetryInterval <= 0 {
		return
	}
	journal.run(1)
	defer journal.run(-1)
	for ctx.Err() == nil {
		next, held, err := self.resumeFileErasures(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			self.log.Warningf("[evs]the file erasures were not read: %s", err)
			next = self.clock.Now().Add(self.settings.FileEraseRetryInterval)
		}
		if held {
			// a later erasure of the path, any device's, may take a held one's versions, and tells this device nothing
			judged := self.clock.Now().Add(max(self.settings.FileEraseRetryInterval, self.settings.FileEraseRetryMaxWait))
			if next.IsZero() || judged.Before(next) {
				next = judged
			}
		}
		var due <-chan time.Time
		if !next.IsZero() {
			due = self.clock.After(next.Sub(self.clock.Now()))
		}
		select {
		case <-ctx.Done():
		case <-journal.wake:
		case <-due:
		}
	}
}
