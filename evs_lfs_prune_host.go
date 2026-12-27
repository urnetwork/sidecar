//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daily run of the git-lfs store's prune (§11.11's prune row; D-EVS-41, owner decisions 141 and 162): the host that
// prunes each repo mounted on this device once a UTC day. ur daemon binds one a network (sidecar_lfs_prunes.go).
//
//	who      a device where the repo is mounted, since a mount's bare repository is what holds every ref and what git
//	         reads the requirements from, and that may write the repo (EvsLfsPruneHostPlan). A repo with no ur/lfs keeps
//	         no objects and takes no run
//	when     at 00:00 UTC on an indexer and 12:00 UTC on any other device, each plus the repo's offset (evsLfsPruneOffset),
//	         or at the first round after it, as when the device slept through it. A device that missed a whole day, one
//	         that is off at its hour every day among them, runs at its next round
//	once     a run that ended writes its day to the evs component's sealed store, lfs-prunes/<repo_id>, so neither a
//	         restart nor a second round runs that day again; a run cut short wrote nothing and runs anew. A device whose
//	         day another device's prune served finds nothing to remove
//	refuse   nothing is removed while storage format 2 is not known to stand, or for any reason Refuse gives: the
//	         prune's own refusals are evs_lfs_prune.go's. A refused or failed run is tried again after RetryMinWait,
//	         doubling to RetryMaxWait, and its day stays open
//	report   each run's end is logged and kept in the record for `ur status`: ids, counts, bytes and reasons, never a
//	         path (I-13). `ur status` also names each repo that keeps git-lfs objects and has no mount here (Unmounted)
//
// One goroutine prunes, a repo at a time, off the daemon's foreground work. Safe for concurrent use.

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
	"sync"
	"time"
)

// Where the host's records sit in the evs component's store, each under its repo's id.
const evsLfsPruneRecordPrefix = "lfs-prunes/"

// Storage format 2, which alone keeps git-lfs objects versionless, does not stand on the network: a prune removes
// nothing.
var ErrEvsLfsPruneFormat = errors.New("evs: a git-lfs prune on a network without storage format 2")

// What the newest verified state makes of this device's prunes.
type EvsLfsPruneHostPlan struct {
	SidecarId Id
	// An unretired and unparked IndexerSet names this device, so its prunes begin at IndexerStart.
	Indexer bool
	// Whether this device may write the repo, and so prunes it.
	Writes func(repoId Id) bool
	// The repos this device may write that can keep git-lfs objects, mounted here or not.
	RepoIds []Id
}

// What a host runs on.
type EvsLfsPruneHostArgs struct {
	// The network's evs client; an error while it cannot be built yet.
	Client func() (*EvsClient, error)
	// The plan now, nil while no verified state stands.
	Plan func() *EvsLfsPruneHostPlan
	// Why nothing of repo may be removed now, nil for nothing, by what the evs client cannot tell: the device's clock,
	// and the repo's lock and this device's rights in the newest state.
	Refuse func(repoId Id) error
	Clock  Clock
	Log    Logger
	// Nil takes the defaults.
	Settings *EvsLfsPruneHostSettings
}

// What `ur status` tells of one repo's prunes on this device.
type EvsLfsPruneStatus struct {
	RepoId Id
	// The last run that ended, zero for none, and what it did.
	RanAt            time.Time
	Window           time.Duration
	ObjectCount      int
	RequiredCount    int
	YoungCount       int
	RemovedCount     int
	RemovedByteCount int64
	// The newest attempt since, when it was refused or failed: its time, zero for none, why, and what it had removed
	// before it stopped.
	RefusedAt           time.Time
	Reason              string
	RefusedRemovedCount int
	// When the next run is due.
	NextAt time.Time
}

// One repo's record as stored.
type evsLfsPruneRecord struct {
	// The newest day this repo needs no run for, as days since the epoch: the last run's, or the one before the repo was
	// first seen here.
	Day int64 `json:"day"`
	// The last run that ended, 0 for none, and what it did.
	RanAtMs          int64 `json:"ran_at_ms,omitempty"`
	WindowMs         int64 `json:"window_ms,omitempty"`
	ObjectCount      int   `json:"object_count,omitempty"`
	RequiredCount    int   `json:"required_count,omitempty"`
	YoungCount       int   `json:"young_count,omitempty"`
	RemovedCount     int   `json:"removed_count,omitempty"`
	RemovedByteCount int64 `json:"removed_byte_count,omitempty"`
	// The newest attempt that was refused or failed since the last run that ended, 0 for none.
	RefusedAtMs         int64  `json:"refused_at_ms,omitempty"`
	Reason              string `json:"reason,omitempty"`
	RefusedRemovedCount int    `json:"refused_removed_count,omitempty"`
	// Where each ref's log stood (evs_lfs_prune_pushes.go).
	Marks []*evsLfsPruneRecordMark `json:"marks,omitempty"`
}

// One ref's mark in a record.
type evsLfsPruneRecordMark struct {
	RefId Id `json:"ref_id"`
	EvsLfsPruneMark
}

// One repo the host prunes.
type evsLfsPrunedRepo struct {
	record *evsLfsPruneRecord
	// The repo keeps git-lfs objects, by the last read of its ur/lfs, and whether one read has answered: a repo that
	// keeps none shows no status line.
	kept   bool
	looked bool
	// The day whose run found no git-lfs store. Held in memory alone: a restart reads the head once more.
	absentDay int64
	// After a refusal: no attempt before retryAt.
	retryAt   time.Time
	retryWait time.Duration
	nextAt    time.Time
}

// Whether the repo is known to keep git-lfs objects: `ur status` names no other.
func (self *evsLfsPrunedRepo) keeps() bool {
	return self.kept || self.record.RanAtMs != 0 || self.record.RefusedAtMs != 0
}

// The prunes of one network's repos on one device.
type EvsLfsPruneHost struct {
	args     *EvsLfsPruneHostArgs
	settings *EvsLfsPruneHostSettings
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	// Starts the rounds, or ends a host that never started.
	startOnce sync.Once
	rounds    *MonitorValue[int]

	stateLock sync.Mutex
	// The client the records below are of; the network's store moving gives another.
	client *EvsClient
	// The repos mounted here that this device prunes.
	repoIdPruned map[Id]*evsLfsPrunedRepo
	// What Unmounted last read of each repo with no mount here.
	repoIdLook map[Id]evsLfsPruneLook
}

// Whether a repo with no mount here kept git-lfs objects when it was read.
type evsLfsPruneLook struct {
	at   time.Time
	kept bool
}

// A host, which Start runs until ctx ends or Close.
func NewEvsLfsPruneHost(ctx context.Context, args *EvsLfsPruneHostArgs) (*EvsLfsPruneHost, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultEvsLfsPruneHostSettings()
	}
	inPeriod := func(start time.Duration) bool { return 0 <= start && start < settings.Period }
	switch {
	case args.Client == nil || args.Plan == nil || args.Refuse == nil || args.Clock == nil:
		return nil, fmt.Errorf("%w: a git-lfs prune host needs its client, plan, refusals and clock", errInvalidSettings)
	case settings.PlanInterval <= 0 || settings.LookMaxWait <= 0 || settings.Period < time.Second || settings.StartSpan < time.Second:
		return nil, fmt.Errorf("%w: a git-lfs prune host's intervals", errInvalidSettings)
	case !inPeriod(settings.IndexerStart) || !inPeriod(settings.DeviceStart):
		return nil, fmt.Errorf("%w: a git-lfs prune starts within its period", errInvalidSettings)
	case settings.RetryMinWait <= 0 || settings.RetryMaxWait < settings.RetryMinWait:
		return nil, fmt.Errorf("%w: a git-lfs prune host's retry waits", errInvalidSettings)
	}
	hostCtx, cancel := context.WithCancel(ctx)
	return &EvsLfsPruneHost{
		args: args, settings: settings, ctx: hostCtx, cancel: cancel, done: make(chan struct{}),
		rounds: NewMonitorValue(0), repoIdPruned: map[Id]*evsLfsPrunedRepo{}, repoIdLook: map[Id]evsLfsPruneLook{},
	}, nil
}

// Begins the rounds. Calling it again, or after Close, does nothing.
func (self *EvsLfsPruneHost) Start() {
	self.startOnce.Do(func() { go self.run() })
}

// How many rounds have ended, and a channel closed as the next one does.
func (self *EvsLfsPruneHost) Rounds() (int, chan struct{}) {
	return self.rounds.Get()
}

// Ends the host once a prune under way has stopped. The records stay for the next start.
func (self *EvsLfsPruneHost) Close() {
	self.cancel()
	self.startOnce.Do(func() { close(self.done) })
	<-self.done
}

// The prunes of the repos that keep git-lfs objects, by repo id.
func (self *EvsLfsPruneHost) Status() []*EvsLfsPruneStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := func(ms int64) time.Time {
		if ms == 0 {
			return time.Time{}
		}
		return time.UnixMilli(ms)
	}
	statuses := []*EvsLfsPruneStatus{}
	for repoId, pruned := range self.repoIdPruned {
		record := pruned.record
		if !pruned.keeps() {
			continue
		}
		statuses = append(statuses, &EvsLfsPruneStatus{
			RepoId: repoId, RanAt: at(record.RanAtMs), Window: time.Duration(record.WindowMs) * time.Millisecond,
			ObjectCount: record.ObjectCount, RequiredCount: record.RequiredCount, YoungCount: record.YoungCount,
			RemovedCount: record.RemovedCount, RemovedByteCount: record.RemovedByteCount,
			RefusedAt: at(record.RefusedAtMs), Reason: record.Reason, RefusedRemovedCount: record.RefusedRemovedCount,
			NextAt: pruned.nextAt,
		})
	}
	slices.SortFunc(statuses, func(a *EvsLfsPruneStatus, b *EvsLfsPruneStatus) int { return a.RepoId.Cmp(b.RepoId) })
	return statuses
}

// The repos this device may write that keep git-lfs objects and have no mount here, so that this device never prunes them,
// by repo id: a person whose repo is mounted nowhere hears of it only from here. They are read when asked and not in the
// rounds, so a device nobody asks sends evs nothing for them: a repo that keeps some once, one that keeps none again
// after PlanInterval. What LookMaxWait leaves unread, or a read that fails, is left out.
func (self *EvsLfsPruneHost) Unmounted(ctx context.Context) []Id {
	plan := self.args.Plan()
	if plan == nil {
		return nil
	}
	client, err := self.args.Client()
	if err != nil {
		return nil
	}
	mounts, err := client.Mounts()
	if err != nil {
		return nil
	}
	lookCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.args.Clock.AfterFunc(self.settings.LookMaxWait, cancel)
	defer stop()
	repoIds := []Id{}
	for _, repoId := range plan.RepoIds {
		if _, mounted := mounts.Get(repoId); mounted {
			continue
		}
		look, looked := func() (evsLfsPruneLook, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			look, looked := self.repoIdLook[repoId]
			return look, looked
		}()
		if !looked || !look.kept && self.settings.PlanInterval <= self.args.Clock.Now().Sub(look.at).Abs() {
			kept, err := NewEvsLfsStore(client.Repo(repoId)).Exists(lookCtx)
			if err != nil {
				if lookCtx.Err() != nil {
					break
				}
				continue
			}
			look = evsLfsPruneLook{at: self.args.Clock.Now(), kept: kept}
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.repoIdLook[repoId] = look
			}()
		}
		if look.kept {
			repoIds = append(repoIds, repoId)
		}
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds
}

// Rounds until ctx ends, each at the next due time or after PlanInterval.
func (self *EvsLfsPruneHost) run() {
	defer close(self.done)
	for self.ctx.Err() == nil {
		next := self.round()
		self.rounds.Update(func(count int) int { return count + 1 })
		select {
		case <-self.ctx.Done():
		case <-ClockAfterAt(self.args.Clock, next):
		}
	}
}

// One round: the mounts and the plan read, then each repo that is due pruned. Answers when the next is due.
func (self *EvsLfsPruneHost) round() time.Time {
	planAt := self.args.Clock.Now().Add(self.settings.PlanInterval)
	plan := self.args.Plan()
	if plan == nil {
		return planAt
	}
	client, err := self.args.Client()
	if err != nil {
		return planAt
	}
	mounts, err := client.Mounts()
	if err != nil {
		return planAt
	}
	next := planAt
	mounted := map[Id]bool{}
	for _, mount := range mounts.List() {
		if self.ctx.Err() != nil {
			return planAt
		}
		if mount.Sync() == nil || !plan.Writes(mount.RepoId) {
			continue
		}
		mounted[mount.RepoId] = true
		pruned, err := self.prunedRepo(client, mount.RepoId)
		if err != nil {
			self.warnf("the prunes of repo %s wait: %s", mount.RepoId, err)
			continue
		}
		self.look(client, mount.RepoId, pruned)
		if dueAt := self.dueAt(plan, mount.RepoId, pruned); !self.args.Clock.Now().Before(dueAt) {
			self.prune(client, mount, pruned)
		}
		nextAt := self.dueAt(plan, mount.RepoId, pruned)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			pruned.nextAt = nextAt
		}()
		if nextAt.Before(next) {
			next = nextAt
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for repoId := range self.repoIdPruned {
		if !mounted[repoId] {
			delete(self.repoIdPruned, repoId)
		}
	}
	return next
}

// The repo's state, its record read the first time.
func (self *EvsLfsPruneHost) prunedRepo(client *EvsClient, repoId Id) (*evsLfsPrunedRepo, error) {
	pruned := func() *evsLfsPrunedRepo {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.client != client {
			self.client = client
			clear(self.repoIdPruned)
			clear(self.repoIdLook)
		}
		return self.repoIdPruned[repoId]
	}()
	if pruned != nil {
		return pruned, nil
	}
	record, err := loadEvsLfsPruneRecord(client.args.Store, repoId)
	if errors.Is(err, ErrSidecarStoreFailed) {
		// a record that does not read tells nothing, and a second run of a day only finds nothing to remove
		self.warnf("the record of repo %s is begun anew: %s", repoId, err)
		record, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	if record == nil {
		// nothing is owed for a day before the repo was here, and the day is written, so a device that is off at its
		// hour each day is known to have missed one
		record = &evsLfsPruneRecord{Day: self.dayOf(self.args.Clock.Now()) - 1}
		if err := storeEvsLfsPruneRecord(client.args.Store, repoId, record); err != nil {
			return nil, err
		}
	}
	pruned = &evsLfsPrunedRepo{record: record, absentDay: record.Day}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdPruned[repoId] = pruned
	return pruned, nil
}

// Reads once since the start whether the repo keeps git-lfs objects, so `ur status` tells of one that waits for its
// first run; the runs read it anew.
func (self *EvsLfsPruneHost) look(client *EvsClient, repoId Id, pruned *evsLfsPrunedRepo) {
	if pruned.looked || pruned.keeps() {
		return
	}
	kept, err := NewEvsLfsStore(client.Repo(repoId)).Exists(self.ctx)
	if err != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pruned.kept, pruned.looked = kept, true
}

// The day a time falls in, counted from the epoch.
func (self *EvsLfsPruneHost) dayOf(at time.Time) int64 {
	return at.UnixMilli() / self.settings.Period.Milliseconds()
}

// When the repo's next prune begins: today's start, or now where a whole day passed without one; tomorrow's once today's
// ran; never before a refusal's wait ends.
func (self *EvsLfsPruneHost) dueAt(plan *EvsLfsPruneHostPlan, repoId Id, pruned *evsLfsPrunedRepo) time.Time {
	start := self.settings.DeviceStart
	if plan.Indexer {
		start = self.settings.IndexerStart
	}
	start += evsLfsPruneOffset(plan.SidecarId, repoId, self.settings.StartSpan)
	now := self.args.Clock.Now()
	today := self.dayOf(now)
	ended := max(pruned.record.Day, pruned.absentDay)
	if today+1 < ended {
		// a record begun while this device's clock was far ahead: no run ends on such a clock, so none is known. A day
		// ahead is a clock set back a little over midnight, whose run stands
		ended = today - 1
	}
	at := now
	if today-1 <= ended {
		at = time.UnixMilli((ended + 1) * self.settings.Period.Milliseconds()).Add(start)
	}
	// a wait longer than any was begun while this device's clock was ahead, and ends as the clock is set right
	if at.Before(pruned.retryAt) && pruned.retryAt.Sub(now) <= self.settings.RetryMaxWait {
		at = pruned.retryAt
	}
	return at
}

// The offset of a device's prunes of a repo within span: u64be(SHA-256(sidecar_id || repo_id)[0:8]) seconds, modulo span.
func evsLfsPruneOffset(sidecarId Id, repoId Id, span time.Duration) time.Duration {
	digest := sha256.Sum256(append(sidecarId.Bytes(), repoId.Bytes()...))
	return time.Duration(binary.BigEndian.Uint64(digest[:8])%uint64(span/time.Second)) * time.Second
}

// One prune of mount's repo, recorded and logged as it ends.
func (self *EvsLfsPruneHost) prune(client *EvsClient, mount *EvsLocalRepo, pruned *evsLfsPrunedRepo) {
	repoId := mount.RepoId
	startedAt := self.args.Clock.Now()
	store := NewEvsLfsStore(client.Repo(repoId))
	record := *pruned.record
	result := &EvsLfsPruneResult{}
	kept, err := store.Exists(self.ctx)
	if err == nil && !kept {
		// no git-lfs store, so nothing to prune this day
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		pruned.kept, pruned.absentDay = false, self.dayOf(startedAt)
		pruned.retryAt, pruned.retryWait = time.Time{}, 0
		return
	}
	keeps := err == nil || pruned.keeps()
	if err == nil {
		marks := map[Id]EvsLfsPruneMark{}
		for _, mark := range record.Marks {
			marks[mark.RefId] = mark.EvsLfsPruneMark
		}
		result, err = EvsLfsPrune(self.ctx, &EvsLfsPruneArgs{
			Store:       store,
			Git:         &EvsLfsGitRepo{Git: mount.git, Dir: mount.BareDir, Settings: client.settings},
			Tips:        EvsLfsMountTips(mount, store.repo),
			PushedSince: EvsLfsMountPushedSince(mount, store.repo, marks),
			IsAdmin:     EvsLfsRepoAdmin(store.repo),
			Refuse:      func(context.Context) error { return self.refuse(client, repoId) },
			Alarm:       func(err error) { self.warnf("the prune window of repo %s: %s", repoId, err) },
		})
		record.Marks = nil
		for refId, mark := range marks {
			record.Marks = append(record.Marks, &evsLfsPruneRecordMark{RefId: refId, EvsLfsPruneMark: mark})
		}
		slices.SortFunc(record.Marks, func(a *evsLfsPruneRecordMark, b *evsLfsPruneRecordMark) int {
			return bytes.Compare(a.RefId[:], b.RefId[:])
		})
	}
	if self.ctx.Err() != nil {
		// cut short: nothing is recorded, so the next start runs it anew
		if 0 < len(result.Removed) {
			self.infof("repo %s: stopped with the daemon after removing %d objects (%d bytes)", repoId, len(result.Removed), result.RemovedByteCount)
		}
		return
	}
	retryAt, retryWait := time.Time{}, time.Duration(0)
	switch {
	case err != nil && !keeps:
		// whether the repo keeps any object is not known, so its record says nothing of it
		retryWait = min(max(2*pruned.retryWait, self.settings.RetryMinWait), self.settings.RetryMaxWait)
		retryAt = self.args.Clock.Now().Add(retryWait)
		self.warnf("repo %s: its git-lfs store is not read, tried again in %s: %s", repoId, retryWait, err)
	case err != nil:
		retryWait = min(max(2*pruned.retryWait, self.settings.RetryMinWait), self.settings.RetryMaxWait)
		retryAt = self.args.Clock.Now().Add(retryWait)
		record.RefusedAtMs, record.Reason, record.RefusedRemovedCount = startedAt.UnixMilli(), err.Error(), len(result.Removed)
		self.warnf("repo %s: refused after removing %d objects (%d bytes), tried again in %s: %s", repoId, len(result.Removed),
			result.RemovedByteCount, retryWait, err)
	default:
		record.Day = self.dayOf(startedAt)
		record.RanAtMs, record.WindowMs = startedAt.UnixMilli(), result.Window.Milliseconds()
		record.ObjectCount, record.RequiredCount, record.YoungCount = result.ObjectCount, result.RequiredCount, result.YoungCount
		record.RemovedCount, record.RemovedByteCount = len(result.Removed), result.RemovedByteCount
		record.RefusedAtMs, record.Reason, record.RefusedRemovedCount = 0, "", 0
		self.infof("repo %s: removed %d of %d objects (%d bytes), %d needed by %d tips and %d recent commits, %d stored or touched within %s, %d reruns",
			repoId, len(result.Removed), result.ObjectCount, result.RemovedByteCount, result.RequiredCount, result.TipCount,
			result.CommitCount, result.YoungCount, result.Window, result.RerunCount)
	}
	if err := storeEvsLfsPruneRecord(client.args.Store, repoId, &record); err != nil {
		// the day still counts as run in this process
		self.warnf("the record of repo %s: %s", repoId, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pruned.record, pruned.kept, pruned.retryAt, pruned.retryWait = &record, keeps, retryAt, retryWait
}

// Why nothing of repo may be removed now, nil for nothing.
func (self *EvsLfsPruneHost) refuse(client *EvsClient, repoId Id) error {
	switch admitted, known := client.Format2Gate(); {
	case !known:
		return ErrEvsFormat2GateUnknown
	case !admitted:
		return ErrEvsLfsPruneFormat
	}
	return self.args.Refuse(repoId)
}

// Logs what a prune did: ids and counts, never a path (I-13).
func (self *EvsLfsPruneHost) infof(format string, arguments ...any) {
	if self.args.Log != nil {
		self.args.Log.Infof("[lfs-prune]"+format, arguments...)
	}
}

// Logs what a prune refused or could not do, as infof does.
func (self *EvsLfsPruneHost) warnf(format string, arguments ...any) {
	if self.args.Log != nil {
		self.args.Log.Warningf("[lfs-prune]"+format, arguments...)
	}
}

// The repo's record, nil where there is none.
func loadEvsLfsPruneRecord(store SidecarStore, repoId Id) (*evsLfsPruneRecord, error) {
	reader, err := store.Open(evsLfsPruneRecordPrefix + repoId.String())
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
	record := &evsLfsPruneRecord{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, fmt.Errorf("%w: a git-lfs prune's record does not parse", ErrSidecarStoreFailed)
	}
	return record, nil
}

// Replaces the repo's record.
func storeEvsLfsPruneRecord(store SidecarStore, repoId Id, record *evsLfsPruneRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(evsLfsPruneRecordPrefix + repoId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
