//go:build !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	storageHostedReposFileName     = "storage.hosted"
	storageHostedReposVersion      = 1
	storageHostedReposMaxByteCount = 4 * 1024 * 1024
	// The hosted store is asked again at most once in this time, whatever asks, once it has answered.
	storageHostedReposAskInterval = time.Minute
	// The wait after a question that got no answer, twice as long after each further one, up to
	// storageHostedReposAskInterval.
	storageHostedReposRetryInterval = 2 * time.Second
	// How long one question may take. A caller whose store at home does not answer waits for it.
	storageHostedReposAskTimeout = 10 * time.Second
)

// What the device's verified log says of a storage that moves to the hosted store.
type storageHostedView struct {
	configRepoId Id
	// Every repo the log names, the config repo among them.
	repoIds []Id
	// The devices that storage still comes from.
	sources []Id
	// api names the hosted store as the network's, whatever the log says: a device that was away reads no log at home
	// once the store there is gone.
	hosted bool
}

// What the list of repos at the hosted service is made of.
type storageHostedReposArgs struct {
	// Where the list is kept.
	Store func() (SidecarStore, error)
	// Whether the device follows the network's log, nil for always.
	Follows func() bool
	// nil while the device has verified no log.
	View func() *storageHostedView
	// Whether the store in use goes into the hosted one as a second device's does (storage_merge_home.go), nil for never.
	Merging func() bool
	// Whether the store in use is this device's own and still has what its move brings to the hosted one, nil for never.
	Brings func() bool
	// Which of repoIds the hosted store holds.
	Ask func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error)
	// Reads the log on from where it is now.
	CatchUp func(ctx context.Context) error
	// The hosted store has the log and the settings, and by the log nothing comes from a device any more. An error has
	// the hosted store asked again.
	Settled func() error
	// Told that repos came to the list, nil for nobody: hints about them come from the hosted store from now on.
	Added func()
	// Told that the hosted store has the network's log from now on, nil for nobody.
	LogCame func()
	// Asks the store in use about one repo.
	AskHome func(ctx context.Context, repoId Id) error
	// The hosted store's endpoints.
	Evs func() (StorageEndpoint, error)
	Gkm func() (StorageEndpoint, error)
	// The life of the Sidecar.
	Ctx   func() context.Context
	Clock Clock
	Log   Logger
}

// Where a network's repos are while its storage moves to the hosted store: one that is active there is there, and any
// other is still in the store at home. The device keeps the list of the first kind. It learns one from the hosted store's
// answer (POST /evs/v1/active-repos), or from the store at home, which says of a repo that it moved. A list that is
// behind costs a second request: neither store takes a write for a repo that is in the other.
type storageHostedRepos struct {
	args *storageHostedReposArgs
	// Holds the one question that runs.
	asking chan struct{}

	stateLock sync.Mutex
	loaded    bool
	repoIds   map[Id]bool
	// The log is with the hosted store.
	logThere bool
	// Our servers said that a repo went on from there to a device, which this device has yet to go over to.
	onward bool
	// When the hosted store was asked last, and the sources the log named then.
	askedAt      time.Time
	askedSources []Id
	// The last question got no answer, or the store at home fell silent or named a repo that went (went) too soon after it:
	// it is asked once more as soon as it has rested (restedWithLock).
	askOwed bool
	// The questions in a row that got no answer.
	refusedCount int
	// How often the list was dropped (clear). An answer to a question from before that is about a store the device has left.
	droppedCount int
	// The device goes over to a store of its own (goOver), and the log it has read is still that of the store it leaves.
	goesOver bool
}

// The list as it is on the disk.
type storageHostedReposFile struct {
	Version  int  `json:"version"`
	LogThere bool `json:"log_there,omitempty"`
	// 16 bytes for each repo.
	RepoIds []byte `json:"repo_ids,omitempty"`
}

// A list that reads its file when it is first asked.
func newStorageHostedRepos(args *storageHostedReposArgs) *storageHostedRepos {
	return &storageHostedRepos{args: args, asking: make(chan struct{}, 1), repoIds: map[Id]bool{}}
}

// Reads the kept list once. One that can't be read is none: the stores say where each repo is.
func (self *storageHostedRepos) loadWithLock() {
	if self.loaded {
		return
	}
	store, err := self.args.Store()
	if err != nil {
		return
	}
	self.loaded = true
	file, err := readStorageHostedRepos(store)
	if err != nil {
		self.args.Log.Warningf("[storage]the list of what moved: %s", err)
		return
	}
	self.logThere = self.logThere || file.LogThere
	for ids := file.RepoIds; 16 <= len(ids); ids = ids[16:] {
		self.repoIds[Id(ids[:16])] = true
	}
}

// The list from its file, empty where there is none yet.
func readStorageHostedRepos(store SidecarStore) (*storageHostedReposFile, error) {
	reader, err := store.Open(storageHostedReposFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &storageHostedReposFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, storageHostedReposMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	file := &storageHostedReposFile{}
	if storageHostedReposMaxByteCount < len(content) || json.Unmarshal(content, file) != nil ||
		file.Version != storageHostedReposVersion || len(file.RepoIds)%16 != 0 {
		return nil, fmt.Errorf("%w: %s does not decode", ErrSidecarStoreFailed, storageHostedReposFileName)
	}
	return file, nil
}

// Writes the list down, or removes its file where nothing is in it.
func (self *storageHostedRepos) keepWithLock() {
	err := func() error {
		store, err := self.args.Store()
		if err != nil {
			return err
		}
		if len(self.repoIds) == 0 && !self.logThere {
			return store.Remove(storageHostedReposFileName)
		}
		file := &storageHostedReposFile{Version: storageHostedReposVersion, LogThere: self.logThere}
		repoIds := make([]Id, 0, len(self.repoIds))
		for repoId := range self.repoIds {
			repoIds = append(repoIds, repoId)
		}
		slices.SortFunc(repoIds, Id.Cmp)
		for _, repoId := range repoIds {
			file.RepoIds = append(file.RepoIds, repoId[:]...)
		}
		content, err := json.Marshal(file)
		if err != nil {
			return err
		}
		writer, err := store.Create(storageHostedReposFileName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if _, err := writer.Write(content); err != nil {
			return err
		}
		return writer.Commit()
	}()
	if err != nil {
		// it holds in memory, and is learned again after a start
		self.args.Log.Warningf("[storage]the list of what moved was not kept: %s", err)
	}
}

// Whether the store in use has the mark of a merge: the hosted store keeps another log than this one, and takes all of it
// at once. A repo that opened there is under that log's word and keys, so no call goes there before this device follows it
// (storageSecondRun.follow), and this store's log is never read there.
func (self *storageHostedRepos) merging() bool {
	return self.args.Merging != nil && self.args.Merging()
}

// See storageRepoRoute. A device that follows no log knows no repo of the network, but what it kept of a move holds from its
// start on, before its follower runs.
func (self *storageHostedRepos) follows() bool {
	if self.args.Follows == nil || self.args.Follows() {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.logThere || len(self.repoIds) != 0
}

// Whether the repo is with the hosted store, as far as this device knows.
func (self *storageHostedRepos) has(repoId Id) bool {
	if self.merging() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.repoIds[repoId]
}

// Whether any repo is.
func (self *storageHostedRepos) any() bool {
	if self.merging() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return len(self.repoIds) != 0
}

// Adds the repos, and tells those who follow the list where one is new.
func (self *storageHostedRepos) add(repoIds ...Id) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.addWithLock(repoIds)
	}()
	if changed && self.args.Added != nil {
		self.args.Added()
	}
}

// Puts repoIds on the list, and whether any is new to it.
func (self *storageHostedRepos) addWithLock(repoIds []Id) bool {
	self.loadWithLock()
	changed := false
	for _, repoId := range repoIds {
		if !self.repoIds[repoId] {
			self.repoIds[repoId] = true
			changed = true
		}
	}
	if changed {
		self.keepWithLock()
	}
	return changed
}

// Takes out a repo that the store at home served while the hosted store didn't.
func (self *storageHostedRepos) remove(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	if self.repoIds[repoId] {
		delete(self.repoIds, repoId)
		self.keepWithLock()
	}
}

// Adds a repo by the word of the store at home that it went to the hosted one. The settings go there before every other
// repo. So where this device doesn't know that the log is there, the hosted store's last answer is from before they
// arrived, as at the very start of a move, and the question goes once more, whatever sources the log names by then: a small
// storage has moved whole, and names none, before the last question has rested.
func (self *storageHostedRepos) went(repoId Id) {
	self.add(repoId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.logThere {
		self.askOwed = true
	}
}

// Whether the log is with the hosted store, as far as this device knows.
func (self *storageHostedRepos) hasLog() bool {
	if self.merging() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.logThere
}

// Keeps whether the hosted service has the network's log.
func (self *storageHostedRepos) setLog(there bool) {
	came := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.setLogWithLock(there)
	}()
	if came && self.args.LogCame != nil {
		self.args.LogCame()
	}
}

// Notes whether the log is there, and whether it came just now.
func (self *storageHostedRepos) setLogWithLock(there bool) bool {
	self.loadWithLock()
	if self.logThere == there {
		return false
	}
	self.logThere = there
	self.keepWithLock()
	return there
}

// Drops the list: the device uses the hosted store for everything, or its storage came home from there.
func (self *storageHostedRepos) clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loaded = true
	self.repoIds, self.logThere, self.onward = map[Id]bool{}, false, false
	self.droppedCount += 1
	self.keepWithLock()
}

// Drops the list as the device goes over to a store of its own. Until it went over nothing is asked: what the log at hand
// says of a move is about the store that it leaves.
func (self *storageHostedRepos) goOver() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.goesOver = true
	}()
	self.clear()
}

// The device has read the log of the store that it went over to, or stays with the one it was leaving.
func (self *storageHostedRepos) wentOver() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.goesOver = false
}

// What the log says of a move, nil for nothing to ask by, and how often the list was dropped before the log was looked at.
func (self *storageHostedRepos) look() (view *storageHostedView, droppedCount int) {
	goesOver := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		droppedCount, goesOver = self.droppedCount, self.goesOver
	}()
	if goesOver {
		return nil, droppedCount
	}
	return self.args.View(), droppedCount
}

// Whether a move is known of, from the log or from what a store said. Without one the hosted store is never asked.
func (self *storageHostedRepos) moving(view *storageHostedView) bool {
	if self.merging() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.logThere || len(self.repoIds) != 0 || view != nil && (view.hosted || len(view.sources) != 0)
}

// Asks the hosted store in the background where that is due: at the first use after a start, when a source came or went
// in the log, until the end of a move is taken in, and again after a question that got no answer.
func (self *storageHostedRepos) wake() {
	self.wakeFor(false)
}

// Asks anew what is at the hosted service, while a move is under way and unless that was asked just now.
func (self *storageHostedRepos) wakeFor(silent bool) {
	view, droppedCount := self.look()
	if view == nil || !self.moving(view) {
		return
	}
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.askOwed = self.askOwed || silent
		return self.askedAt.IsZero() ||
			self.restedWithLock() && (self.askOwed || !slices.Equal(self.askedSources, view.sources) || self.overWithLock(view))
	}()
	if !due {
		return
	}
	select {
	case self.asking <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-self.asking }()
		ctx := self.args.Ctx()
		err := self.askHeld(ctx, view, droppedCount)
		if err == nil {
			err = self.settle(ctx, view)
		}
		if err != nil {
			self.args.Log.Infof("[storage]the hosted store was not asked what moved: %s", err)
		}
	}()
}

// Whether the last question is long enough ago: storageHostedReposAskInterval, or less while none is answered.
func (self *storageHostedRepos) restedWithLock() bool {
	wait := storageHostedReposAskInterval
	if 0 < self.refusedCount {
		wait = min(wait, storageHostedReposRetryInterval<<min(self.refusedCount-1, 16))
	}
	return self.askedAt.IsZero() || wait <= self.args.Clock.Now().Sub(self.askedAt)
}

// Asks the hosted store and waits, for a call that the store at home didn't answer. Nothing where it was asked too short a
// time ago (restedWithLock), or where no move is known of.
func (self *storageHostedRepos) ask(ctx context.Context) {
	view, droppedCount := self.look()
	if view == nil || !self.moving(view) {
		return
	}
	select {
	case self.asking <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-self.asking }()
	rested := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.restedWithLock()
	}()
	if !rested {
		return
	}
	if err := self.askHeld(ctx, view, droppedCount); err != nil && ctx.Err() == nil {
		self.args.Log.Infof("[storage]the hosted store was not asked what moved: %s", err)
	}
}

// One question, by the caller that holds asking and looked at the log. The answer adds to the list. Without one the list
// stays as it was. Nothing is asked where the list was dropped since the look: the caller may have waited for another one's
// question, while the device went over to another store.
func (self *storageHostedRepos) askHeld(ctx context.Context, view *storageHostedView, droppedCount int) error {
	dropped := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.droppedCount != droppedCount {
			return true
		}
		self.askedAt, self.askedSources, self.askOwed = self.args.Clock.Now(), slices.Clone(view.sources), false
		return false
	}()
	if dropped {
		return nil
	}
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer self.args.Clock.AfterFunc(storageHostedReposAskTimeout, cancel)()
	there, err := self.args.Ask(askCtx, view.configRepoId, view.repoIds)
	if err != nil {
		// as our servers refuse a device that asks before they took the log, at the start of a move. They take it seconds
		// later, and until this device hears of that its person sees no move and reads nothing of what went
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.askOwed = true
		self.refusedCount += 1
		return err
	}
	merging := self.merging()
	repoIds := make([]Id, 0, len(there))
	for repoId := range there {
		repoIds = append(repoIds, repoId)
	}
	added, logCame := func() (added bool, logCame bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refusedCount = 0
		if merging || self.droppedCount != droppedCount {
			// a merge began meanwhile, or this device went over to a store that the answer says nothing of
			return false, false
		}
		// the settings go only after the log
		return self.addWithLock(repoIds), there[view.configRepoId] && self.setLogWithLock(true)
	}()
	if added && self.args.Added != nil {
		self.args.Added()
	}
	if logCame && self.args.LogCame != nil {
		self.args.LogCame()
	}
	return nil
}

// Tells Settled once the move is over. While the settings are with the hosted store the log is too, so what it says there
// now is the whole of it, and the last source ends only once its store is empty. Never on the goroutine of a call: a read
// of the log can wait for one.
func (self *storageHostedRepos) settle(ctx context.Context, view *storageHostedView) error {
	over := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.overWithLock(view)
	}()
	if !over {
		return nil
	}
	if err := self.args.CatchUp(ctx); err != nil {
		return err
	}
	if view = self.args.View(); view == nil || len(view.sources) != 0 {
		return nil
	}
	return self.args.Settled()
}

// Whether the move is over by the log as this device has it.
func (self *storageHostedRepos) overWithLock(view *storageHostedView) bool {
	return len(view.sources) == 0 && self.repoIds[view.configRepoId]
}

// See storageRepoRoute. The store at home says of a repo of its own that it moved. Where it is silent the hosted store is
// asked, and gkm at home, which gives no reason, has evs there asked.
func (self *storageHostedRepos) left(ctx context.Context, repoId Id, err error) bool {
	if self.merging() {
		return false
	}
	if claim, ok := StorageMoveClaimOf(err); ok {
		if claim.Mode != StorageModeHosted {
			return false
		}
		self.went(repoId)
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	switch {
	case storeSilent(err):
		self.ask(ctx)
	case gkmRepoRefused(err) && self.moving(self.args.View()):
		if claim, ok := StorageMoveClaimOf(self.args.AskHome(ctx, repoId)); ok && claim.Mode == StorageModeHosted {
			self.went(repoId)
		}
	}
	return self.has(repoId)
}

// See storageRepoRoute. A device whose own store still has a repo of its move stays with it: no other device has that one.
// To one that goes over to a store of its own the answer is late, and about the store that it leaves.
func (self *storageHostedRepos) wentOn(err error) bool {
	claim, moved := StorageMoveClaimOf(err)
	if !moved || claim.Mode != StorageModeNetwork || self.merging() || self.args.Brings != nil && self.args.Brings() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.goesOver {
		return false
	}
	self.onward = true
	return true
}

// Whether the storage went on from our servers to a device that this one has yet to go over to (wentOn).
func (self *storageHostedRepos) goesOnward() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.onward
}

// See storageRepoRoute.
func (self *storageHostedRepos) hostedEvs() (StorageEndpoint, error) {
	return self.args.Evs()
}

// See storageRepoRoute.
func (self *storageHostedRepos) hostedGkm() (StorageEndpoint, error) {
	return self.args.Gkm()
}

// What the store in use said to a call that it refused or left unanswered. False where the network's storage isn't on its
// way to the hosted store by it, so that the device may follow the answer as a whole (followStoreMoved).
func (self *storageHostedRepos) heard(err error) bool {
	claim, moved := StorageMoveClaimOf(err)
	switch {
	case moved && self.merging():
		return false
	case !moved:
		if storeSilent(err) {
			self.wakeFor(true)
		}
		return true
	case claim.HolderId != nil && *claim.HolderId == (Id{}):
		self.setLog(true)
		return true
	}
	return claim.Mode == StorageModeHosted
}

// The log's client while the hosted store has the log and the store at home is still in use.
type storageHostedLogClient struct {
	log    ConfigLogClient
	hosted *storageHostedRepos
}

var _ ConfigLogClient = (*storageHostedLogClient)(nil)

// Goes back to the store at home only on api's word that it doesn't have the log, never for want of an answer.
func (self *storageHostedLogClient) heard(err error) {
	var apiError *SidecarApiError
	if errors.As(err, &apiError) && apiError.Status == http.StatusConflict && apiError.Code == storageLogLocalCode {
		self.hosted.setLog(false)
	}
}

// See ConfigLogClient.
func (self *storageHostedLogClient) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	projection, err := self.log.ReadConfigProjection(ctx, after)
	self.heard(err)
	return projection, err
}

// See ConfigLogClient.
func (self *storageHostedLogClient) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	pin, err := self.log.PublishConfigBase(ctx, base)
	self.heard(err)
	return pin, err
}

// See ConfigLogClient.
func (self *storageHostedLogClient) PostConfigReseed(ctx context.Context, upload *ConfigReseedUpload) (*ConfigReseedAnswer, error) {
	answer, err := self.log.PostConfigReseed(ctx, upload)
	self.heard(err)
	return answer, err
}

// See ConfigLogClient.
func (self *storageHostedLogClient) PostConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	pin, err := self.log.PostConfigDelta(ctx, signed)
	self.heard(err)
	return pin, err
}

// See ConfigLogClient.
func (self *storageHostedLogClient) PostConfigProjection(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	pin, err := self.log.PostConfigProjection(ctx, base)
	self.heard(err)
	return pin, err
}

// Hears that repos came to a Sidecar's list. Nil in a build without an evs client of the Sidecar's (evs_component.go).
var sidecarHostedReposCame func(sidecar *Sidecar)

// Hears that the network's log came to the hosted store. Nil in a build without a runner of moves (storage_move_run.go).
var sidecarHostedLogCame func(sidecar *Sidecar)

// Whether a Sidecar's own store is in use and still has what its move brings to the hosted one. Nil in a build that holds
// no store (storage_upgrade_clean.go).
var sidecarBringsStore func(sidecar *Sidecar) bool

// This Sidecar's list, kept with its store tracker, which holds nothing that keeps the Sidecar.
func (self *Sidecar) hostedRepos() *storageHostedRepos {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	return tracker.hostedReposWithLock()
}

// The list, made at its first use.
func (self *storageStoreTracker) hostedReposWithLock() *storageHostedRepos {
	if self.hostedRepos == nil {
		self.hostedRepos = newSidecarHostedRepos(self)
	}
	return self.hostedRepos
}

// The list as a Sidecar keeps it.
func newSidecarHostedRepos(tracker *storageStoreTracker) *storageHostedRepos {
	device := tracker.sidecar
	sidecar := device.Value()
	clock, log := clockOrReal(sidecar.clock), sidecar.log
	held := func() (*Sidecar, error) {
		if sidecar := device.Value(); sidecar != nil {
			return sidecar, nil
		}
		return nil, ErrSidecarClosed
	}
	endpoint := func(of func(*StorageStoreHandle) StorageEndpoint) func() (StorageEndpoint, error) {
		return func() (StorageEndpoint, error) {
			sidecar, err := held()
			if err != nil {
				return StorageEndpoint{}, err
			}
			handle := sidecar.hostedStoreHandle()
			return of(handle), handle.Err()
		}
	}
	evsAt := func(sidecar *Sidecar, endpoint StorageEndpoint) *evsHttp {
		http := &evsHttp{settings: sidecar.settings.Evs, clock: clock}
		http.setEndpoint(endpoint)
		return http
	}
	repos := newStorageHostedRepos(&storageHostedReposArgs{
		Store: func() (SidecarStore, error) {
			sidecar, err := held()
			if err != nil {
				return nil, err
			}
			store, _, err := sidecar.storageStateStore()
			return store, err
		},
		Follows: func() bool {
			sidecar := device.Value()
			return sidecar != nil && sidecar.ConfigFollower() != nil
		},
		View: storageHostedViewOf(device),
		Merging: func() bool {
			sidecar := device.Value()
			if sidecar == nil {
				return false
			}
			record, err := sidecar.storageStateRecord()
			if err != nil || record.StoreMerge == nil {
				return false
			}
			state, err := sidecar.verifiedConfigState()
			return err == nil && record.StoreMerge.of(state.genesisChain)
		},
		Brings: func() bool {
			sidecar := device.Value()
			return sidecar != nil && sidecarBringsStore != nil && sidecarBringsStore(sidecar)
		},
		Evs: endpoint((*StorageStoreHandle).Evs),
		Gkm: endpoint((*StorageStoreHandle).Gkm),
		CatchUp: func(ctx context.Context) error {
			sidecar, err := held()
			if err != nil {
				return err
			}
			follower := sidecar.ConfigFollower()
			if follower == nil || follower.Client() == nil {
				return ErrSidecarActNoAuthority
			}
			return follower.Client().CatchUp(ctx)
		},
		Added: func() {
			if sidecar := device.Value(); sidecar != nil && sidecarHostedReposCame != nil {
				sidecarHostedReposCame(sidecar)
			}
		},
		LogCame: func() {
			if sidecar := device.Value(); sidecar != nil {
				// whoever has the log has the storage by api's word (owner decision 1188), and the last answer is from before
				sidecar.followStorageLimits(true)
				if sidecarHostedLogCame != nil {
					sidecarHostedLogCame(sidecar)
				}
			}
		},
		Ctx: func() context.Context {
			if sidecar := device.Value(); sidecar != nil && sidecar.ctx != nil {
				return sidecar.ctx
			}
			return context.Background()
		},
		Clock: clock,
		Log:   log,
	})
	// the hosted store has not answered yet, or refused the last question
	var refused atomic.Bool
	refused.Store(true)
	repos.args.Ask = func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
		sidecar, err := held()
		if err != nil {
			return nil, err
		}
		hosted, err := repos.args.Evs()
		if err != nil {
			return nil, err
		}
		there, err := evsAt(sidecar, hosted).activeRepos(ctx, configRepoId, repoIds)
		if refused.Swap(err != nil) && err == nil && sidecarHostedLogCame != nil {
			// our servers take no question of a network whose log they don't have, so the log is there by now, and the
			// settings follow it: a device that moves the storage may go off between the two
			sidecarHostedLogCame(sidecar)
		}
		return there, err
	}
	repos.args.AskHome = func(ctx context.Context, repoId Id) error {
		sidecar, err := held()
		if err != nil {
			return err
		}
		tracker := sidecar.storeTracker()
		tracker.stateLock.Lock()
		inUse := tracker.inUse.clone()
		tracker.stateLock.Unlock()
		home := sidecar.StoreHandle(inUse)
		if err := home.Err(); err != nil || storageRefHosted(inUse) {
			return err
		}
		endpoint := home.Evs()
		// home's own word, and not where that sends the call
		endpoint.repoRoute = nil
		return evsAt(sidecar, endpoint).callMessage(ctx, &evsCall{
			route: "GET /evs/v1/repos/{repo_id}", method: http.MethodGet, path: "/evs/v1/repos/" + evsUrlId(repoId),
			repoId: repoId, role: evsScopeRead,
		}, nil)
	}
	repos.args.Settled = func() error {
		sidecar, err := held()
		if err != nil {
			return err
		}
		return sidecar.leaveHomeStore(repos)
	}
	return repos
}

// What this Sidecar's verified log says of a storage that moves, worked out once for each state.
func storageHostedViewOf(device weak.Pointer[Sidecar]) func() *storageHostedView {
	var stateLock sync.Mutex
	var of weak.Pointer[ConfigState]
	var kept *storageHostedView
	return func() *storageHostedView {
		sidecar := device.Value()
		if sidecar == nil {
			return nil
		}
		state, err := sidecar.verifiedConfigState()
		if err != nil {
			return nil
		}
		hosted := sidecar.storageModeKnown() && storageRefHosted(sidecar.currentStoreRef())
		stateLock.Lock()
		defer stateLock.Unlock()
		if kept == nil || of.Value() != state {
			acl, err := state.Acl()
			if err != nil {
				return nil
			}
			configRepoId, ok := acl.ConfigRepoId()
			if !ok {
				return nil
			}
			view := &storageHostedView{configRepoId: configRepoId, repoIds: acl.RepoIds()}
			for _, source := range state.HostedStorageSources() {
				view.sources = append(view.sources, source.SidecarId)
			}
			of, kept = weak.Make(state), view
		}
		view := *kept
		view.hosted = hosted
		return &view
	}
}

// The device keeps the store at home in use while changes that it made for it wait: from there each goes to where its repo
// is by now, and the hosted store has no queue that would take them along.
var errStorageQueueFirst = errors.New("storage: what waits for the store at home goes first")

// errStorageQueueFirst while a change of this device's waits for the store at home in use, which has it delivered now.
func (self *Sidecar) queueGoesFirst() error {
	client := self.EvsClient()
	if client == nil {
		return nil
	}
	waits, err := client.queueWaitsHere()
	if err != nil || !waits {
		return err
	}
	client.writeQueue().wakeDelivery()
	return errStorageQueueFirst
}

// Goes over to the hosted store for everything, once nothing comes from a device any more and nothing of this device's waits
// for the store at home. The device whose store it was goes over as it removes that store (storageTeamMover.leaveHome).
func (self *Sidecar) leaveHomeStore(repos *storageHostedRepos) error {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	inUse, selection := tracker.inUse.clone(), tracker.selection
	tracker.stateLock.Unlock()
	identity := self.currentIdentity()
	if identity == nil || inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId {
		return nil
	}
	if !storageRefHosted(inUse) {
		if err := self.queueGoesFirst(); err != nil {
			return err
		}
		if _, err := self.followStoreMoved(&selection, StorageMoveClaim{Mode: StorageModeHosted}); err != nil {
			return err
		}
	}
	repos.clear()
	return nil
}

// Whether this device uses the hosted store for everything, as far as it knows for certain: by api's word, by the store
// in use, and by the log, in which no storage comes from a device any more.
func (self *Sidecar) usesHostedStoreAlone() bool {
	current, inUse := self.StorageStoreRefs()
	if current.Mode != StorageModeHosted || inUse.Mode != StorageModeHosted || !self.storageModeKnown() {
		return false
	}
	state, err := self.verifiedConfigState()
	return err == nil && len(state.HostedStorageSources()) == 0
}
