//go:build !ios_extension

// The file erasures this device began and has not finished (§11.12's file and reconcile rows; STORE-4;
// evs_file_erase.go): a file whose removal committed and whose content still stands is listed nowhere by evs, so the
// device that erased it keeps what the person confirmed and carries it on, at its next start and until it is done.
//
//	kept     file-erases/<record id> in the evs component's sealed directory, one an erasure, from before the path's
//	         removal until its content is gone and, on the keys route, its search index rewritten. The record's id is
//	         random, since the erasure's own id is drawn from the path and a file's name in the store is not sealed
//	due      at once where a run was cut off, else FileEraseRetryInterval after a try that failed, doubling to
//	         FileEraseRetryMaxWait, or when an index rewrite's own wait ends. One erasure runs at a time on a client,
//	         a person's and a carried one alike
//	judged   a try reads who may erase and what stands again, as the person's own act does. It goes on only with what
//	         they confirmed: the same newest version, removed. Where the path never came off, nothing was done and the
//	         record goes, once a removal still on its way must have landed
//	held     a try that finds the file written again, the repo locked, or this device no longer its admin holds the
//	         record for good, listed stalled: the person looks again and erases the path again, or leaves it. Rights
//	         given back resume nothing
//	index    a file written again after the erasure's ERASE holds back nothing: the keys are gone, and what is left is to
//	         clear the search index of the erased versions and say the erasure complete, which every device lists as
//	         unfinished until then. A try does that alone and touches nothing of the new file's. A directory made at
//	         the path is the same, and evs shows no version below one, so the record keeps what a try needs, the
//	         erased version and the size that bounds its search documents. So it does where the
//	         new file was erased too: that erasure takes away the records of earlier ones that destroyed nothing, and
//	         leaves one with its index to finish
//	listed   Erasures shows a record evs lists no erasure for yet as waiting with its next try, and as stalled once
//	         held or on a client that runs no tries (ResumeFileErasures' callers)
//
// A client with no store keeps none, and the same path erased again finishes the erasure as before. Paths are in the
// sealed record alone, never in a log (I-13). On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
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
	held     bool
	// Its ERASE committed, so what is left is the search index's part.
	erased bool
	// It ended in the pass that read it.
	gone bool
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
	Held       bool   `json:"held,omitempty"`
	Erased     bool   `json:"erased,omitempty"`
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
		erased: file.Erased, paddedSize: file.PaddedSize,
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
		NextTryMs: record.nextTry.UnixMilli(), TryCount: record.tryCount, Held: record.held, Erased: record.erased,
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
		if earlier.erasureId() == record.erasureId() {
			record.recordId = earlier.recordId
		}
	}
	record.begunAt, record.nextTry = now, now
	return record, self.write(record)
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

// Takes away the record and each earlier one of the same path whose version target's erasure took with it, but one whose
// own ERASE committed: see the file header's index row.
func (self *evsFileEraseJournal) finish(record *evsFileEraseRecord, target *evsFileEraseTarget) {
	self.forget(record)
	records, err := self.records()
	if err != nil {
		self.log.Warningf("[evs]a path's earlier file erasures were not read: %s", err)
		return
	}
	for _, earlier := range records {
		if earlier.repoId != record.repoId || earlier.refId != record.refId || earlier.path != record.path || earlier.erased {
			continue
		}
		for _, version := range target.versions {
			if !version.Removed && version.Version == earlier.version {
				self.forget(earlier)
				break
			}
		}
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
// Those in listed are given their next try there and left out.
func (self *evsFileEraseJournal) listed(repoId Id, eraserId Id, listed []*SidecarErasure) ([]*SidecarErasure, error) {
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
		switch {
		case erasure == nil:
			erasure = &SidecarErasure{ErasureId: record.erasureId(), Path: record.path, EraserSidecarId: eraserId, State: SidecarErasureWaiting}
			begun = append(begun, erasure)
		case erasure.State == SidecarErasureDone:
			continue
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
	journal := self.fileEraseJournal()
	next := time.Time{}
	if journal.store == nil {
		return next, nil
	}
	release, err := journal.take(ctx)
	if err != nil {
		return next, err
	}
	defer release()
	records, err := journal.records()
	if err != nil {
		return next, err
	}
	for _, record := range records {
		if !record.held && !self.clock.Now().Before(record.nextTry) {
			self.Repo(record.repoId).resumeFileErase(ctx, record)
			if err := ctx.Err(); err != nil {
				return time.Time{}, err
			}
		}
		if !record.gone && !record.held && (next.IsZero() || record.nextTry.Before(next)) {
			next = record.nextTry
		}
	}
	return next, nil
}

// One try of a recorded erasure: see the file header's judged and held rows.
func (self *EvsRepo) resumeFileErase(ctx context.Context, record *evsFileEraseRecord) {
	journal := self.client.fileEraseJournal()
	hold := func() {
		journal.hold(record)
		self.fileEraseEvent(&SidecarErasure{ErasureId: record.erasureId(), State: SidecarErasureStalled})
	}
	target, err := self.fileEraseTarget(ctx, record.refName, record.path)
	ended := errors.Is(err, ErrEvsFileErased)
	switch {
	case record.route != EvsFileEraseKeys:
	case ended:
		// the path's last file is erased, this record's or a later one
		target, err = self.fileEraseRecorded(ctx, record)
	case errors.Is(err, ErrEvsFileErasePath), errors.Is(err, ErrEvsSlotKeysIncomplete):
		// a directory stands at the path, or stood there since, and evs shows no version below one
		if self.resumeFileEraseIndex(ctx, record, record.target()) {
			return
		}
	}
	switch {
	case ctx.Err() != nil:
		return
	case ended && err == nil && target.version.Version == record.version, errors.Is(err, ErrEvsFileErased):
		journal.forget(record)
		self.fileEraseEvent(&SidecarErasure{ErasureId: record.erasureId(), State: SidecarErasureDone})
		return
	case evsFileEraseHeld(err):
		hold()
		return
	case err != nil:
		self.client.log.Warningf("[evs]a file erasure was not carried on: %s", err)
		journal.later(record, time.Time{})
		return
	case target.refId != record.refId || target.route != record.route:
		hold()
		return
	case target.version.Version != record.version:
		switch {
		case self.resumeFileEraseIndex(ctx, record, target.at(record.version)):
		case ended:
			// the later erasure took this one's version with it
			journal.forget(record)
		default:
			hold()
		}
		return
	case !target.removed():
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

// The target of a recorded erasure on the keys route whose path's last file is erased: its version is that file's.
func (self *EvsRepo) fileEraseRecorded(ctx context.Context, record *evsFileEraseRecord) (*evsFileEraseTarget, error) {
	refId, err := self.resolveRefId(ctx, record.refName, nil)
	if err != nil {
		return nil, err
	}
	target := &evsFileEraseTarget{refName: record.refName, refId: refId, path: record.path, route: record.route}
	if target.versions, err = self.erasureVersions(ctx, record.refName, record.path); err != nil {
		return nil, err
	}
	for _, version := range target.versions {
		if !version.Removed {
			target.version = version
			return target, nil
		}
	}
	return nil, ErrEvsPathAbsent
}

// One try of what an erasure's ERASE left to do, target being the path as the person confirmed it and something else
// standing there since: see the file header's index row. A try that fails is made again later. False where no ERASE of
// it committed, so nothing is destroyed and what stands there is not what they confirmed.
func (self *EvsRepo) resumeFileEraseIndex(ctx context.Context, record *evsFileEraseRecord, target *evsFileEraseTarget) bool {
	if target == nil || target.route != EvsFileEraseKeys {
		return false
	}
	later := func(err error) bool {
		if ctx.Err() == nil {
			// the record of a try cut off is due already
			self.client.log.Warningf("[evs]a file erasure's index rewrite was not carried on: %s", err)
			self.client.fileEraseJournal().later(record, time.Time{})
		}
		return true
	}
	refId, err := self.resolveRefId(ctx, record.refName, nil)
	if err != nil {
		return later(err)
	}
	if refId != record.refId {
		return false
	}
	erasures, err := self.ReadErasures(ctx, 0)
	if err != nil {
		return later(err)
	}
	erasureId := record.erasureId()
	var newest *EvsErasure
	for _, erasure := range erasures {
		if id, _, applies := erasure.completionState(); applies && id == erasureId {
			newest = erasure
		}
	}
	if newest == nil {
		return false
	}
	erased := &EvsFileErased{ErasureId: erasureId, Route: EvsFileEraseKeys, State: SidecarErasureDone}
	if !newest.Complete {
		index, err := self.fileEraseIndex(ctx, target, erasureId)
		if err != nil {
			return later(err)
		}
		if index != nil {
			erased = self.fileEraseRewrite(ctx, index, erasureId, newest.Note)
		}
	}
	if ctx.Err() == nil {
		self.fileEraseSettle(record, target, erased)
	}
	return true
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
		next, err := self.ResumeFileErasures(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			self.log.Warningf("[evs]the file erasures were not read: %s", err)
			next = self.clock.Now().Add(self.settings.FileEraseRetryInterval)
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
