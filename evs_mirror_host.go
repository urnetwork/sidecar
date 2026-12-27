//go:build !ios_extension

// The full mirrors a device keeps (§11.13's durability, contents, status and erasure rows; D-EVS-17, R-EVS-17, owner
// decisions 90, 94, 150, 177): the host that runs one EvsMirror for each repo the device's designation covers. ur
// daemon composes one a network, since an indexer is an always-on daemon, never an app (§3.6).
//
//	plan      every PlanInterval the newest verified state is asked which repos this device mirrors (EvsMirrorPlan). A
//	          device no designation names for mirror keeps none and asks evs for nothing
//	sync      a planned repo is synced at once the first time, HintWait after a change another device made to it, and
//	          every SyncInterval whether or not one was heard of, so a mirror stays well inside §11.13's hour. A lease
//	          on the whole repo (§11.10) brings the changes. A sync takes the ERASEs first, so a hinted erasure leaves
//	          the mirror before anything else is read
//	check     after the first whole sync, then every CheckInterval, everything held is read again and hashed
//	failure   a sync or check that fails is tried again after RetryMinWait, doubling to RetryMaxWait; what was held stays
//	leaving   a mirror whose repo leaves the plan is judged by its fate (EvsMirrorFate): paused, it stays as it is;
//	          ended, its designation retired, it goes once evs answers each head it holds, or one whose history goes on
//	          from it, so the last copy of what evs lost or replaced is never deleted; gone, the device reads the repo
//	          no longer or its restore window passed, it goes at once (§5.9's delete row). A repo mounted here keeps its
//	          objects, which the mount reads, and is judged again every SyncInterval, so they go once no mount stands
//
// The repos mirrored are kept in the evs component's sealed store under mirrored-repos, written before a repo's first
// sync and after its files are gone, so a restart still knows a mirror whose designation ended while it was off.
//
// One goroutine syncs and checks, a repo at a time, so a device mirroring many repos holds one repo's buffers. Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The host's record in the evs component's store.
const evsMirrorHostRecordName = "mirrored-repos"

// What becomes of a mirror this device keeps of a repo its plan no longer names.
type EvsMirrorFate int

const (
	// Nothing says that the designation ended: the device is suspended or parked, holds no key of the designation's
	// services, or the repo is deleted and may be restored. It stays as it is, and is not synced.
	EvsMirrorPaused EvsMirrorFate = iota
	// No designation has this device mirror the repo, or the device holds the network's store itself.
	EvsMirrorEnded
	// The device reads the repo no longer, or its deletion can no longer be undone.
	EvsMirrorGone
)

// The fate at state of the mirror sidecarId keeps of repoId, which its designations cover no longer (sidecar_mirrors.go's
// table). now is what a deletion's window is measured to.
func evsMirrorFateAt(state *ConfigState, sidecarId Id, repoId Id, services EvsMirrorServicesFunction, holdsStore bool, now time.Time) EvsMirrorFate {
	acl, err := state.Acl()
	row := state.SidecarRow(sidecarId)
	if err != nil || row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 || acl.Suspended(sidecarId) {
		return EvsMirrorPaused
	}
	repo := acl.Repo(repoId)
	if repo == nil {
		return EvsMirrorPaused
	}
	if !aclRepoRowStands(repo) {
		deletion := repo.GetDeletion()
		if deletion.GetNow() || DefaultAclAccessLogSettings().RepoRestoreWindow < now.Sub(time.UnixMilli(deletion.GetDeletedTimeMs())) {
			return EvsMirrorGone
		}
		return EvsMirrorPaused
	}
	if !slices.Contains(state.RepoReaders(repoId), sidecarId) {
		return EvsMirrorGone
	}
	unreadable := slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool {
		if indexer.SidecarId != sidecarId {
			return false
		}
		if services == nil {
			return true
		}
		_, opened := services(indexer)
		return !opened
	})
	if unreadable && !holdsStore {
		return EvsMirrorPaused
	}
	return EvsMirrorEnded
}

// What the newest verified state asks of this device's mirrors.
type EvsMirrorHostPlan struct {
	// The repos to keep full mirrors of.
	RepoIds []Id
	// The fate of a mirror kept of any other repo.
	Fate func(repoId Id) EvsMirrorFate
}

// What a host runs on.
type EvsMirrorHostArgs struct {
	// The network's evs client; an error while it cannot be built yet.
	Client func() (*EvsClient, error)
	// The plan now, nil while no verified state stands.
	Plan  func() *EvsMirrorHostPlan
	Clock Clock
	Log   Logger
	// Nil takes the defaults.
	Settings *EvsMirrorHostSettings
}

// One repo the host mirrors.
type evsHostedMirror struct {
	repoId Id
	mirror *EvsMirror
	// The repo is in the newest plan; a mirror left behind by the plan is not.
	planned bool
	// When the next sync is due, zero while one runs.
	dueAt     time.Time
	retryWait time.Duration
	// The newest version a change named, by ref, since the last sync ended.
	refIdVersions map[Id]uint64
	// Each ref's head as the last sync read it, so a change it has answered asks for no other.
	refIdHeads map[Id]uint64
	// Ends the repo's lease.
	endLease context.CancelFunc
}

// The mirrors one device keeps of one network.
type EvsMirrorHost struct {
	args     *EvsMirrorHostArgs
	settings *EvsMirrorHostSettings
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	wake     chan struct{}
	leases   sync.WaitGroup
	// Starts the rounds, or ends a host that never started.
	startOnce sync.Once
	rounds    *MonitorValue[int]

	stateLock sync.Mutex
	// The client the mirrors below are of; the network's store moving gives another.
	client        *EvsClient
	repoIdMirrors map[Id]*evsHostedMirror
	// The newest time each sidecar signed a change this device read and verified, for ur status's newest sign.
	sidecarIdSeenAt map[Id]time.Time
}

// A host, which Start runs until ctx ends or Close.
func NewEvsMirrorHost(ctx context.Context, args *EvsMirrorHostArgs) (*EvsMirrorHost, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultEvsMirrorHostSettings()
	}
	switch {
	case args.Client == nil || args.Plan == nil || args.Clock == nil:
		return nil, fmt.Errorf("%w: a mirror host needs its client, plan and clock", errInvalidSettings)
	case settings.PlanInterval <= 0 || settings.SyncInterval <= 0 || settings.HintWait <= 0 || settings.CheckInterval <= 0:
		return nil, fmt.Errorf("%w: a mirror host's intervals are positive", errInvalidSettings)
	case settings.RetryMinWait <= 0 || settings.RetryMaxWait < settings.RetryMinWait:
		return nil, fmt.Errorf("%w: a mirror host's retry waits", errInvalidSettings)
	}
	hostCtx, cancel := context.WithCancel(ctx)
	host := &EvsMirrorHost{
		args: args, settings: settings, ctx: hostCtx, cancel: cancel,
		done: make(chan struct{}), wake: make(chan struct{}, 1), repoIdMirrors: map[Id]*evsHostedMirror{},
		sidecarIdSeenAt: map[Id]time.Time{}, rounds: NewMonitorValue(0),
	}
	return host, nil
}

// Begins the rounds. Calling it again, or after Close, does nothing.
func (self *EvsMirrorHost) Start() {
	self.startOnce.Do(func() { go self.run() })
}

// How many rounds have ended, and a channel closed as the next one does.
func (self *EvsMirrorHost) Rounds() (int, chan struct{}) {
	return self.rounds.Get()
}

// Ends the host once its sync has stopped. What it holds stays for the next start.
func (self *EvsMirrorHost) Close() {
	self.cancel()
	self.startOnce.Do(func() { close(self.done) })
	<-self.done
	self.leases.Wait()
}

// The mirror this device keeps of repoId by its designation, nil for one it keeps none of.
func (self *EvsMirrorHost) Mirror(repoId Id) *EvsMirror {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if hosted := self.repoIdMirrors[repoId]; hosted != nil && hosted.planned {
		return hosted.mirror
	}
	return nil
}

// The newest time at which sidecarId signed a change this device has read and verified since this process started, never
// later than now; false for none.
func (self *EvsMirrorHost) SeenAt(sidecarId Id) (time.Time, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at, ok := self.sidecarIdSeenAt[sidecarId]
	return at, ok
}

// Logs a failure at the level a person looks for one at: ids and reasons, never a path (I-13).
func (self *EvsMirrorHost) logf(format string, arguments ...any) {
	if self.args.Log != nil && self.args.Log.V(1).Enabled() {
		self.args.Log.Infof("[mirror]"+format, arguments...)
	}
}

// Rounds until ctx ends, each at the next due time or a change's wake.
func (self *EvsMirrorHost) run() {
	defer close(self.done)
	defer self.endLeases()
	for self.ctx.Err() == nil {
		next := self.round()
		self.rounds.Update(func(count int) int { return count + 1 })
		select {
		case <-self.ctx.Done():
		case <-self.wake:
		case <-ClockAfterAt(self.args.Clock, next):
		}
	}
}

// One round: the plan followed, then each due mirror synced. Answers when the next is due.
func (self *EvsMirrorHost) round() time.Time {
	planAt := self.args.Clock.Now().Add(self.settings.PlanInterval)
	plan := self.args.Plan()
	if plan == nil {
		return planAt
	}
	client, err := self.args.Client()
	if err != nil {
		return planAt
	}
	if err := self.follow(client, plan); err != nil {
		self.logf("the plan waits: %s", err)
		return planAt
	}
	for _, hosted := range self.due() {
		if self.ctx.Err() != nil {
			return planAt
		}
		self.tend(hosted, plan)
	}
	next := planAt
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, hosted := range self.repoIdMirrors {
		if !hosted.dueAt.IsZero() && hosted.dueAt.Before(next) {
			next = hosted.dueAt
		}
	}
	return next
}

// Takes the plan: a repo new to it starts, one back in it goes on, and one that left it is judged at the next tend.
func (self *EvsMirrorHost) follow(client *EvsClient, plan *EvsMirrorHostPlan) error {
	if err := self.load(client); err != nil {
		return err
	}
	planned := map[Id]bool{}
	started := []*evsHostedMirror{}
	for _, repoId := range plan.RepoIds {
		planned[repoId] = true
		self.stateLock.Lock()
		held := self.repoIdMirrors[repoId] != nil
		self.stateLock.Unlock()
		if held {
			continue
		}
		hosted, err := self.newHosted(client, repoId)
		if err != nil {
			return err
		}
		started = append(started, hosted)
	}
	if 0 < len(started) {
		// before any file of theirs, so no mirror is ever unknown to a later start
		if err := self.store(client, started, nil); err != nil {
			return err
		}
	}
	leased := []*evsHostedMirror{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, hosted := range started {
			self.repoIdMirrors[hosted.repoId] = hosted
		}
		now := self.args.Clock.Now()
		for repoId, hosted := range self.repoIdMirrors {
			if hosted.planned == planned[repoId] {
				continue
			}
			hosted.planned = planned[repoId]
			hosted.dueAt, hosted.retryWait = now, 0
			if hosted.planned {
				leased = append(leased, hosted)
			} else if hosted.endLease != nil {
				hosted.endLease()
				hosted.endLease = nil
			}
		}
	}()
	for _, hosted := range leased {
		self.lease(client, hosted)
	}
	return nil
}

// A mirror of repoId that nothing plans yet.
func (self *EvsMirrorHost) newHosted(client *EvsClient, repoId Id) (*evsHostedMirror, error) {
	mirror, err := NewEvsMirror(client, repoId, self.settings.Mirror)
	if err != nil {
		return nil, err
	}
	return &evsHostedMirror{repoId: repoId, mirror: mirror, dueAt: self.args.Clock.Now(), refIdVersions: map[Id]uint64{}, refIdHeads: map[Id]uint64{}}, nil
}

// The mirrors kept in client's store, by an earlier process or an earlier client, read once a client.
func (self *EvsMirrorHost) load(client *EvsClient) error {
	self.stateLock.Lock()
	loaded := self.client == client
	self.stateLock.Unlock()
	if loaded {
		return nil
	}
	self.endLeases()
	repoIds, err := loadEvsMirroredRepos(client.args.Store)
	if err != nil {
		return err
	}
	kept := map[Id]*evsHostedMirror{}
	for _, repoId := range repoIds {
		if kept[repoId], err = self.newHosted(client, repoId); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdMirrors, self.client = kept, client
	return nil
}

// The host's record as stored.
type evsMirroredReposRecord struct {
	RepoIds []Id `json:"repo_ids"`
}

// The repos the record names, none where there is none.
func loadEvsMirroredRepos(store SidecarStore) ([]Id, error) {
	reader, err := store.Open(evsMirrorHostRecordName)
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
	record := &evsMirroredReposRecord{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, fmt.Errorf("%w: the mirrored repos do not parse", ErrSidecarStoreFailed)
	}
	return record.RepoIds, nil
}

// Rewrites the record with started added and ended taken out.
func (self *EvsMirrorHost) store(client *EvsClient, started []*evsHostedMirror, ended *evsHostedMirror) error {
	repoIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Collect(maps.Keys(self.repoIdMirrors))
	}()
	for _, hosted := range started {
		repoIds = append(repoIds, hosted.repoId)
	}
	if ended != nil {
		repoIds = slices.DeleteFunc(repoIds, func(repoId Id) bool { return repoId == ended.repoId })
	}
	slices.SortFunc(repoIds, Id.Cmp)
	data, err := json.Marshal(&evsMirroredReposRecord{RepoIds: repoIds})
	if err != nil {
		return err
	}
	writer, err := client.args.Store.Create(evsMirrorHostRecordName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Leases every ref of the repo, so evs hints this device of each push to it. It waits for nothing: until the lease
// stands, and where it is refused, the repo is synced every SyncInterval.
func (self *EvsMirrorHost) lease(client *EvsClient, hosted *evsHostedMirror) {
	ctx, cancel := context.WithCancel(self.ctx)
	self.stateLock.Lock()
	hosted.endLease = cancel
	self.stateLock.Unlock()
	self.leases.Add(1)
	go func() {
		defer self.leases.Done()
		defer cancel()
		if err := client.StartSubscriptions(); err != nil {
			self.logf("repo %s has no lease: %s", hosted.repoId, err)
			return
		}
		subscription, err := client.subscribeOnceKeyed(ctx, hosted.repoId, &EvsSubscribeArgs{Changes: func(change *EvsRepoChange) {
			self.changed(hosted, change)
		}})
		if err != nil {
			if ctx.Err() == nil {
				self.logf("repo %s has no lease: %s", hosted.repoId, err)
			}
			return
		}
		if err := client.subscriber.dropStored(hosted.repoId, nil, nil); err != nil {
			self.logf("repo %s's earlier lease stays: %s", hosted.repoId, err)
		}
		<-ctx.Done()
		if self.ctx.Err() == nil {
			// the repo left the plan; a host that ends keeps its lease for the next start
			subscription.Close()
		}
	}()
}

// Ends every repo's lease wait with the host.
func (self *EvsMirrorHost) endLeases() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, hosted := range self.repoIdMirrors {
		if hosted.endLease != nil {
			hosted.endLease()
			hosted.endLease = nil
		}
	}
}

// A change of a mirrored repo: its sync comes HintWait from now, unless one is due before. It never blocks.
func (self *EvsMirrorHost) changed(hosted *evsHostedMirror, change *EvsRepoChange) {
	sooner := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if change.SignerSidecarId != (Id{}) {
			// when it signed, not when this device read it: a start reads pushes weeks old. A clock ahead of this
			// device's shows it no later than now
			at := change.SignedAt
			if now := self.args.Clock.Now(); now.Before(at) {
				at = now
			}
			if self.sidecarIdSeenAt[change.SignerSidecarId].Before(at) {
				self.sidecarIdSeenAt[change.SignerSidecarId] = at
			}
		}
		if change.Version <= hosted.refIdHeads[change.RefId] {
			// the mirror's own sync raised the pin this change comes from
			return false
		}
		hosted.refIdVersions[change.RefId] = max(hosted.refIdVersions[change.RefId], change.Version)
		at := self.args.Clock.Now().Add(self.settings.HintWait)
		if hosted.dueAt.IsZero() || 0 < hosted.retryWait || !at.Before(hosted.dueAt) {
			// a running sync's end looks at the versions itself, and a failing one keeps its wait
			return false
		}
		hosted.dueAt = at
		return true
	}()
	if sooner {
		select {
		case self.wake <- struct{}{}:
		default:
		}
	}
}

// The mirrors whose time has come, the longest due first, each marked as running.
func (self *EvsMirrorHost) due() []*evsHostedMirror {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.args.Clock.Now()
	due := []*evsHostedMirror{}
	for _, hosted := range self.repoIdMirrors {
		if !hosted.dueAt.IsZero() && !now.Before(hosted.dueAt) {
			due = append(due, hosted)
		}
	}
	slices.SortFunc(due, func(a *evsHostedMirror, b *evsHostedMirror) int {
		if order := a.dueAt.Compare(b.dueAt); order != 0 {
			return order
		}
		return a.repoId.Cmp(b.repoId)
	})
	for _, hosted := range due {
		hosted.dueAt = time.Time{}
	}
	return due
}

// One due mirror synced, and checked where a check is due, or judged where the plan left it; then its next time set.
func (self *EvsMirrorHost) tend(hosted *evsHostedMirror, plan *EvsMirrorHostPlan) {
	self.stateLock.Lock()
	planned := hosted.planned
	self.stateLock.Unlock()
	var err error
	if planned {
		err = self.syncAndCheck(hosted)
	} else {
		var left bool
		if left, err = self.leave(hosted, plan); left {
			return
		}
	}
	if err != nil && self.ctx.Err() == nil {
		self.logf("repo %s's mirror waits: %s", hosted.repoId, err)
	}
	behind := planned && err == nil && self.behindChanges(hosted)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.args.Clock.Now()
	switch {
	case err != nil:
		hosted.retryWait = min(max(2*hosted.retryWait, self.settings.RetryMinWait), self.settings.RetryMaxWait)
		hosted.dueAt = now.Add(hosted.retryWait)
	case behind:
		hosted.retryWait, hosted.dueAt = 0, now.Add(self.settings.HintWait)
	default:
		hosted.retryWait, hosted.dueAt = 0, now.Add(self.settings.SyncInterval)
	}
}

// The mirror brought to evs's heads, then hashed again where its last check is CheckInterval old.
func (self *EvsMirrorHost) syncAndCheck(hosted *evsHostedMirror) error {
	if _, err := hosted.mirror.Sync(self.ctx); err != nil {
		return err
	}
	state, err := hosted.mirror.loadState()
	if err != nil {
		return err
	}
	if state.CheckedMs != 0 && self.args.Clock.Now().Sub(time.UnixMilli(state.CheckedMs)) < self.settings.CheckInterval {
		return nil
	}
	_, err = hosted.mirror.Check(self.ctx)
	return err
}

// Whether a change named a version past what the mirror's last sync read as its ref's head: one that landed as the sync
// ran. It is asked for once, then left to the next change or interval, so a version evs never answers starts no loop.
func (self *EvsMirrorHost) behindChanges(hosted *evsHostedMirror) bool {
	state, err := hosted.mirror.loadState()
	if err != nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, refState := range state.Refs {
		hosted.refIdHeads[refState.RefId] = refState.HeadVersion
	}
	behind := false
	for refId, version := range hosted.refIdVersions {
		behind = behind || hosted.refIdHeads[refId] < version
	}
	clear(hosted.refIdVersions)
	return behind
}

// A mirror the plan left, by its fate: true once it is gone from this device.
func (self *EvsMirrorHost) leave(hosted *evsHostedMirror, plan *EvsMirrorHostPlan) (bool, error) {
	fate := EvsMirrorPaused
	if plan.Fate != nil {
		fate = plan.Fate(hosted.repoId)
	}
	if fate != EvsMirrorEnded && fate != EvsMirrorGone {
		return false, nil
	}
	client := hosted.mirror.client
	// the mount reads the same objects, so they stay while it stands, and the mirror stays known, to go after it
	if mounted, err := client.repoMounted(hosted.repoId); err != nil || mounted {
		return false, err
	}
	if fate == EvsMirrorEnded {
		if superseded, err := hosted.mirror.superseded(self.ctx); err != nil || !superseded {
			return false, err
		}
	}
	if err := hosted.mirror.forget(); err != nil {
		return false, err
	}
	if err := self.store(client, nil, hosted); err != nil {
		return false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.repoIdMirrors, hosted.repoId)
	return true, nil
}

// Whether repoId is mounted on this device: its mount's record, which stands before a start has loaded the registry.
func (self *EvsClient) repoMounted(repoId Id) (bool, error) {
	reader, err := self.args.Store.Open(evsMountDirectory + repoId.String())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, reader.Close()
}

// Whether evs answers each ref the mirror holds at the mirror's own version with the same chain, or at a later one whose
// history goes on from it, so nothing the mirror holds is lost with it. A head lost, put back or replaced by another
// history, however far that one went, keeps the mirror.
func (self *EvsMirror) superseded(ctx context.Context) (bool, error) {
	heads, err := self.listHeads(ctx)
	if err != nil {
		return false, err
	}
	refIdHeads := map[Id]*protocol.EvsHeadSummary{}
	for _, head := range heads {
		refId, _ := IdFromBytes(head.GetRefId())
		refIdHeads[refId] = head
	}
	refs, err := self.store.Refs()
	if err != nil {
		return false, err
	}
	for _, ref := range refs {
		if continued, err := self.continued(ctx, ref, refIdHeads[ref.RefId]); err != nil || !continued {
			return false, err
		}
	}
	return true, nil
}

// Whether head, as evs lists it and nil for none, is the one ref holds or continues it: every statement evs has past
// ref verified and chained from ref's chain to head's, as a sync takes them. A version evs does not serve, or a chain
// that ends elsewhere, is no continuation, and no alarm, for a store seeded again from an older copy leaves one for as
// long as the mirror stays; a read that failed is an error, and says neither.
func (self *EvsMirror) continued(ctx context.Context, ref *EvsMirrorRef, head *protocol.EvsHeadSummary) (bool, error) {
	version, chain := ref.Version, ref.Chain
	if version < head.GetVersion() {
		if err := self.askMovedBoundary(ctx, ref.RefId, head); err != nil {
			return false, err
		}
	}
	key := evsRefKey{repoId: self.repoId, refId: ref.RefId}
	// as many statements a walk as its bound holds, whatever their size
	windowCount := max(1, uint64(self.client.settings.CatchUpByteCount/int64(DefaultEvsFormatSettings().StatementMaxByteCount)))
	for version < head.GetVersion() {
		walked, gap, err := self.client.subscriber.walkLogAs(ctx, key, version, chain, min(head.GetVersion(), version+windowCount), true)
		if errors.Is(err, ErrEvsChainBroken) || errors.Is(err, ErrEvsVersionRule) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if gap || len(walked) == 0 {
			return false, nil
		}
		last := walked[len(walked)-1]
		version, chain = last.Version, last.Chain
	}
	return version == head.GetVersion() && bytes.Equal(head.GetChain(), chain[:]), nil
}

// Takes the full mirror away, its refs first, so a kill part way leaves objects a later sync finds and never a ref
// raised past what is held. The cache, which may hold writes not yet delivered, is not the mirror's, nor is a segment
// one of its holds still protects.
func (self *EvsMirror) forget() error {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	store := self.store
	store.writeLock.Lock()
	defer store.writeLock.Unlock()
	store.cacheRevision += 1
	entries, err := store.store.List("")
	if err != nil {
		return err
	}
	heldSegmentNames := map[string]bool{}
	for _, entry := range entries {
		if hold, ok := strings.CutPrefix(entry.Name, evsMirrorCacheHoldDirectory+"/"); ok {
			segment, _, _ := strings.Cut(hold, "/")
			heldSegmentNames[string(EvsMirrorSegments)+"/"+segment] = true
		}
	}
	isRef := func(entry SidecarStoreEntry) bool { return strings.HasPrefix(entry.Name, evsMirrorRefDirectory+"/") }
	for _, refs := range []bool{true, false} {
		for _, entry := range entries {
			if isRef(entry) != refs || heldSegmentNames[entry.Name] || strings.HasPrefix(entry.Name, evsMirrorCacheDirectory) {
				continue
			}
			if err := store.store.Remove(entry.Name); err != nil {
				return err
			}
		}
	}
	return nil
}
