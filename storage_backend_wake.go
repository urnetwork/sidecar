//go:build !sidecar_http && !ios_extension

// A holder's wakes through api (D-PROTO-24, §6.8's Local stores, §18.7's Community wakes, FS-129's phone clause): a
// subscriber whose lease is live but whose hints stream to the holder is closed, a phone whose app sleeps among them,
// gets each evs:<repo_id> hint through POST /sidecar/hint, so api's script and §18.7's evs-class enqueue run for it
// and §19.4's push sender wakes it; the woken device reopens its hints stream (storage_hints.go's dialer), whose
// reset carries the rest. Two parts:
//
//	pick      StorageWakePush is a held store's Push in its router's place: every hint goes to the router as it
//	          would alone, and each evs:<repo_id> hint for a client with no open hints stream also goes to the wake
//	          for that client's sidecar. evs hints only the clients whose lease is live, so those are the
//	          subscribers whose lease is live and whose stream is closed. Each attempt checks the lease and stream
//	          again. No other topic goes this way: a sleeping
//	          phone learns of the log, the keys and everything else at its next wake or resync, from its holder
//	lost      a phone the system suspends closes nothing: its stream stands until its silence ends it (§6.7's keepalive),
//	          and what the stream was given meanwhile reached nobody. So the evs hints an open stream took are kept
//	          WakeLostStreamInterval, and go to the wake where the stream ends so, the lease and the streams checked as
//	          for any other
//	batch     StorageWake keeps the newest version per (repo topic, target sidecar), never lowering one, and sends
//	          what it keeps WakeBatchInterval after the first of a batch, the oldest first, WakeItemMaxCount items a
//	          call and never more than SidecarHintMaxItemCount, one call at a time
//	refused   a 429 puts the call's items back, any newer version kept in their place, and waits its retry_after_ms
//	          (WakeRateLimitInterval when it named none) before the next call; any other failed call puts them back
//	          and waits the wait api named, else WakeRetryInterval; a call api will never take, 400 or 403 for the
//	          whole of it, is dropped; so is each item api answers alone with anything but 200, 403 for a target
//	          that is no client of the network among them
//	bound     at most WakePendingMaxCount wakes wait, and WakeTargetMaxCount clients' sidecars are kept; past either
//	          a new wake is dropped or the client named longest ago forgotten, its subscriber's next wake or resync
//	          covering it, since a hint is lossy state sync and never a mailbox
//
// A wake carries a sidecar id, a repo's topic and its push sequence, no hint bytes: api learns no ref, chain or push
// id. The holder's own sidecar is never asked for: it serves its own store in process. The limits are
// SidecarStorageSettings.Hints' Wake fields, every one a setting (QD-702). The barriers
// storage_backend_wake.send.before and .after sit around each call. Nothing logs a topic, a version or a sidecar id
// (I-13). Safe for concurrent use.
//
// A Sidecar makes one wake for each store it holds (Sidecar.storageWakeEngines, which the storage component opens the
// store's service with), sending through its own api client on its own token, and closes it with the store.

package sidecar

import (
	"container/list"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// Sends one call's items and answers a result for each, in order: the holder's own SidecarApi.SidecarHint.
type StorageWakeSend func(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error)

// What NewStorageWake takes.
type StorageWakeArgs struct {
	// Required.
	Send StorageWakeSend
	// Its Hints' Wake fields are the wake's limits; nil takes the defaults.
	Settings *SidecarStorageSettings
	// nil is real time.
	Clock Clock
	// The holder's own sidecar, read at each wake, which is never asked for: the holder serves its own store in
	// process and needs no wake, so api learns nothing of a commit only the holder hears. nil, and the zero id it
	// answers before the holder has an identity, exclude none.
	OwnSidecarId func() Id
}

// What a wake has counted.
type StorageWakeStats struct {
	// Calls api answered 200, and the items it answered 200 for.
	CallCount uint64
	ItemCount uint64
	// Items api answered alone with anything else, each dropped.
	RefusedItemCount uint64
	// Calls answered 429, and calls that failed any other way.
	RateLimitedCount uint64
	FailedCount      uint64
	// Wakes dropped: one past WakePendingMaxCount, or one of a call api will never take.
	DroppedCount uint64
	// Queued wakes that became unnecessary or ineligible before an API call.
	SkippedCount uint64
	// Wakes waiting now.
	PendingCount int
}

// One wake: a repo's topic for one sidecar.
type storageWakeKey struct {
	topic     string
	sidecarId Id
}

// A version waiting to be sent and its optional last check before each attempt.
type storageWakePending struct {
	version     uint64
	stillNeeded func(context.Context) bool
}

// See the file header's batch, refused and bound.
type StorageWake struct {
	ctx      context.Context
	cancel   context.CancelFunc
	clock    Clock
	settings *SidecarStorageHintsSettings
	send     StorageWakeSend
	// the holder's own sidecar, never asked for; nil for none
	ownSidecarId func() Id
	done         chan struct{}

	stateLock sync.Mutex
	// the newest version of each wake that waits, and the wakes in the order they first waited
	pending map[storageWakeKey]storageWakePending
	order   []storageWakeKey
	stats   StorageWakeStats
	// closed and replaced as the wakes or the stats change: the run loop's wait for a first wake, and a test's
	changed chan struct{}
}

// A wake sending through args.Send, running until ctx ends or Close.
func NewStorageWake(ctx context.Context, args *StorageWakeArgs) (*StorageWake, error) {
	if args == nil || args.Send == nil {
		return nil, errors.New("storage wake: a wake needs its Send")
	}
	hints := defaultSidecarStorageHintsSettings()
	if args.Settings != nil && args.Settings.Hints != nil {
		hints = args.Settings.Hints
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &StorageWake{
		ctx:          cancelCtx,
		cancel:       cancel,
		clock:        clockOrReal(args.Clock),
		settings:     hints,
		send:         args.Send,
		ownSidecarId: args.OwnSidecarId,
		done:         make(chan struct{}),
		pending:      map[storageWakeKey]storageWakePending{},
		changed:      make(chan struct{}),
	}
	go self.run()
	return self, nil
}

// Ends the wake and waits for its call, if one is out, to return; what waits is dropped, each subscriber's resync
// covering it. A nil wake, and one closed already, has nothing to end.
func (self *StorageWake) Close() {
	if self == nil {
		return
	}
	self.cancel()
	<-self.done
}

// What the wake has counted, and a channel closed at its next change.
func (self *StorageWake) Stats() (StorageWakeStats, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stats := self.stats
	stats.PendingCount = len(self.pending)
	return stats, self.changed
}

// Wakes everything waiting on Stats' channel: what waits, or a count, changed.
func (self *StorageWake) changeWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// Keeps version of topic for sidecarId to ask api for, unless a newer one waits. A topic POST /sidecar/hint does not
// take, the zero sidecar and version 0 are ignored, so no call ever carries an item the route refuses, and so is the
// holder's own sidecar (StorageWakeArgs.OwnSidecarId).
func (self *StorageWake) Wake(sidecarId Id, topic string, version uint64) {
	self.queueWake(sidecarId, topic, storageWakePending{version: version})
}

// Queues a wake that can be checked again while it waits.
func (self *StorageWake) queueWake(sidecarId Id, topic string, wake storageWakePending) {
	if sidecarId == (Id{}) || wake.version == 0 || !ValidSidecarHintTopic(topic) {
		return
	}
	if self.ownSidecarId != nil && sidecarId == self.ownSidecarId() {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return
	}
	self.keepWithLock(storageWakeKey{topic: topic, sidecarId: sidecarId}, wake)
	self.changeWithLock()
}

// Keeps version for key, never lowering what waits; false, counted, when key is new and there is no room.
func (self *StorageWake) keepWithLock(key storageWakeKey, wake storageWakePending) bool {
	if stored, ok := self.pending[key]; ok {
		if stored.version <= wake.version {
			self.pending[key] = wake
		}
		return true
	}
	if self.settings.WakePendingMaxCount <= len(self.pending) {
		self.stats.DroppedCount += 1
		return false
	}
	self.pending[key] = wake
	self.order = append(self.order, key)
	return true
}

// How many wakes wait, once at least one does; false when the wake ended first.
func (self *StorageWake) awaitPending() (int, bool) {
	for {
		self.stateLock.Lock()
		count := len(self.order)
		changed := self.changed
		self.stateLock.Unlock()
		if 0 < count {
			return count, true
		}
		select {
		case <-changed:
		case <-self.ctx.Done():
			return 0, false
		}
	}
}

// Takes the oldest wakes, at most maxCount and one call's worth, with the version each held.
func (self *StorageWake) take(maxCount int) ([]storageWakeKey, []storageWakePending) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := min(len(self.order), maxCount, max(1, min(self.settings.WakeItemMaxCount, SidecarHintMaxItemCount)))
	if count <= 0 {
		return nil, nil
	}
	keys := slices.Clone(self.order[:count])
	self.order = slices.Delete(self.order, 0, count)
	wakes := make([]storageWakePending, count)
	for i, key := range keys {
		wakes[i] = self.pending[key]
		delete(self.pending, key)
	}
	self.changeWithLock()
	return keys, wakes
}

// Waits timeout on the wake's clock; false when the wake ended first.
func (self *StorageWake) wait(timeout time.Duration) bool {
	select {
	case <-self.clock.After(timeout):
		return true
	case <-self.ctx.Done():
		return false
	}
}

// The file header's batch and refused: a batch is what waits WakeBatchInterval after its first wake, sent in as many
// calls as it takes, one after another; what comes while it goes is the next batch.
func (self *StorageWake) run() {
	defer close(self.done)
	for {
		if _, ok := self.awaitPending(); !ok {
			return
		}
		if !self.wait(self.settings.WakeBatchInterval) {
			return
		}
		remaining, ok := self.awaitPending()
		if !ok {
			return
		}
		for 0 < remaining {
			keys, wakes := self.take(remaining)
			if len(keys) == 0 {
				break
			}
			finished, retry := self.call(keys, wakes)
			if self.ctx.Err() != nil {
				return
			}
			remaining -= finished
			if retry > 0 && !self.wait(retry) {
				return
			}
		}
	}
}

// Rechecks the batch and sends eligible wakes. Returns how many entries are finished and how long a failed call
// must wait before retrying its eligible entries.
func (self *StorageWake) call(keys []storageWakeKey, wakes []storageWakePending) (finished int, retry time.Duration) {
	testHookBarrier("storage_backend_wake.send.before", "")
	items := make([]*SidecarHintItem, 0, len(keys))
	readyKeys, readyWakes := keys[:0], wakes[:0]
	for i, key := range keys {
		wake := wakes[i]
		if wake.stillNeeded != nil && !wake.stillNeeded(self.ctx) {
			finished += 1
			continue
		}
		readyKeys = append(readyKeys, key)
		readyWakes = append(readyWakes, wake)
		items = append(items, &SidecarHintItem{
			SidecarId: key.sidecarId,
			Topic:     key.topic,
			Version:   strconv.FormatUint(wake.version, 10),
			Kind:      SidecarHintKindEvsHeadChanged,
		})
	}
	if finished != 0 {
		self.stateLock.Lock()
		self.stats.SkippedCount += uint64(finished)
		self.changeWithLock()
		self.stateLock.Unlock()
	}
	if len(items) == 0 || self.ctx.Err() != nil {
		return len(keys), 0
	}
	results, err := self.send(self.ctx, items)
	testHookBarrier("storage_backend_wake.send.after", "")

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	defer self.changeWithLock()
	if err == nil && len(results) != len(items) {
		err = ErrSidecarApiReply
	}
	if err == nil {
		self.stats.CallCount += 1
		for _, result := range results {
			if result != nil && result.Status == http.StatusOK {
				self.stats.ItemCount += 1
			} else {
				self.stats.RefusedItemCount += 1
			}
		}
		return len(keys), 0
	}
	if self.ctx.Err() != nil {
		return len(keys), 0
	}
	var apiErr *SidecarApiError
	refused := errors.As(err, &apiErr)
	if errors.Is(err, ErrSidecarApiArgs) || (refused && (apiErr.Status == http.StatusBadRequest || apiErr.Status == http.StatusForbidden)) {
		// api will not take this call however often it is asked
		self.stats.FailedCount += 1
		self.stats.DroppedCount += uint64(len(items))
		return len(keys), 0
	}
	self.putBackWithLock(readyKeys, readyWakes)
	retry = self.settings.WakeRetryInterval
	if refused && apiErr.Status == http.StatusTooManyRequests {
		self.stats.RateLimitedCount += 1
		retry = self.settings.WakeRateLimitInterval
	} else {
		self.stats.FailedCount += 1
	}
	if refused && 0 < apiErr.RetryAfterMs {
		retry = time.Duration(apiErr.RetryAfterMs) * time.Millisecond
	}
	return finished, retry
}

// Puts a failed call's wakes back in front of those that came since, each keeping the newer of its version and one
// that came for it meanwhile.
func (self *StorageWake) putBackWithLock(keys []storageWakeKey, wakes []storageWakePending) {
	since := self.order
	sinceWakes := self.pending
	self.order = nil
	self.pending = map[storageWakeKey]storageWakePending{}
	for i, key := range keys {
		wake := wakes[i]
		if newer, ok := sinceWakes[key]; ok && wake.version <= newer.version {
			wake = newer
		}
		self.keepWithLock(key, wake)
	}
	for _, key := range since {
		self.keepWithLock(key, sinceWakes[key])
	}
}

// The file header's pick: the router's Push with wake's wakes, which a held store's engines take in the router's place
// (StorageWakeEngines).
//
// api takes a sidecar id, and evs names clients, so this keeps each client's sidecar, from three places. The store's
// authenticator names it at every request of an admitted caller (StorageWakeEngines), so a client that made a lease
// is known from the request that made it, whatever its hints stream did. OpenStream names it for a stream opened
// through this Push. And the router's own table names it at every hint, read before the router forgets a client
// whose life is over (ClientIdleLifetime, an hour, which a lease may outlive). It keeps WakeTargetMaxCount of them,
// the one named longest ago going first. A client none of the three has named is not woken, the holder knowing no
// sidecar to ask api for: its next wake or resync covers it.
// The EVS notifier supplies the original client and sidecar from the matching lease and bypasses these lookups.
//
// HintSidecars names the sidecar itself, so an evs hint through it wakes each sidecar no open stream serves, one no
// stream has named among them. Lock order: this one's, never with the router's held.
type StorageWakePush struct {
	router         *StorageHintRouter
	wake           *StorageWake
	targetMaxCount int

	stateLock sync.Mutex
	// each client's element of targets, whose front is the client named last and whose back the one named longest
	// ago
	clientTargets map[Id]*list.Element
	targets       *list.List
	// evs hints for a client with no open stream that nothing had named
	unresolvedCount uint64
	// the newest evs hint of each topic an open stream took, of the last lostStreamInterval, at most givenMaxCount
	given              map[storageGivenKey]*storageGiven
	givenMaxCount      int
	lostStreamInterval time.Duration
}

// A client and the topic of a hint its open stream took.
type storageGivenKey struct {
	clientId Id
	topic    string
}

// What a wake for that hint needs, where the stream turns out lost.
type storageGiven struct {
	sidecarId    Id
	hint         *ClientHint
	hasLiveLease func(context.Context, Id, Id) bool
	at           time.Time
}

// One client's sidecar, an element of StorageWakePush's targets.
type storageWakeTarget struct {
	clientId  Id
	sidecarId Id
}

var _ Push = (*StorageWakePush)(nil)

// The router's Push with wake's wakes. A nil wake wakes no one: the router alone. settings nil takes the defaults;
// its Hints' WakeTargetMaxCount bounds the clients kept.
func NewStorageWakePush(router *StorageHintRouter, wake *StorageWake, settings *SidecarStorageSettings) *StorageWakePush {
	hints := defaultSidecarStorageHintsSettings()
	if settings != nil && settings.Hints != nil {
		hints = settings.Hints
	}
	push := &StorageWakePush{
		router:             router,
		wake:               wake,
		targetMaxCount:     hints.WakeTargetMaxCount,
		clientTargets:      map[Id]*list.Element{},
		targets:            list.New(),
		given:              map[storageGivenKey]*storageGiven{},
		givenMaxCount:      hints.WakePendingMaxCount,
		lostStreamInterval: hints.WakeLostStreamInterval,
	}
	if wake != nil {
		router.setLost(push.streamLost)
	}
	return push
}

// Keeps hint, which clientId's open stream took, in case the stream turns out lost. Past givenMaxCount, those older than
// lostStreamInterval gone, it is not kept.
func (self *StorageWakePush) keepGiven(clientId Id, sidecarId Id, hint *ClientHint, hasLiveLease func(context.Context, Id, Id) bool) {
	if self.lostStreamInterval <= 0 {
		return
	}
	now := self.router.clock.Now()
	key := storageGivenKey{clientId: clientId, topic: hint.Topic}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.given[key]; !ok && self.givenMaxCount <= len(self.given) {
		maps.DeleteFunc(self.given, func(_ storageGivenKey, given *storageGiven) bool {
			return self.lostStreamInterval < now.Sub(given.at)
		})
		if self.givenMaxCount <= len(self.given) {
			return
		}
	}
	self.given[key] = &storageGiven{sidecarId: sidecarId, hint: hint, hasLiveLease: hasLiveLease, at: now}
}

// Queues a wake for each hint clientId's lost stream took of late. One a newer stream of the client's already carries in
// its reset is dropped by queueWake, which finds that stream open.
func (self *StorageWakePush) streamLost(clientId Id) {
	now := self.router.clock.Now()
	lost := func() []*storageGiven {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		lost := []*storageGiven{}
		for key, given := range self.given {
			if key.clientId != clientId {
				continue
			}
			delete(self.given, key)
			if now.Sub(given.at) <= self.lostStreamInterval {
				lost = append(lost, given)
			}
		}
		return lost
	}()
	for _, given := range lost {
		self.queueWake(clientId, given.sidecarId, given.hint, given.hasLiveLease)
	}
}

// The engines of a held store whose Push wakes its sleeping subscribers through wake: engines, given the service's
// host with NewStorageWakePush over its router in the router's place and, where the host's authenticator is the
// store's own, that authenticator naming each admitted caller's sidecar to it. A host whose Push is no router's, and
// a nil wake, leave engines and the host as they are.
//
// The storage component makes one wake a held store through Sidecar.storageWakeEngines, its Send the Sidecar's own
// SidecarApi.SidecarHint and its own sidecar the holder's, opens the store's service with these engines, and closes
// the wake with the store.
func StorageWakeEngines(engines SidecarStorageEngines, wake *StorageWake, settings *SidecarStorageSettings) SidecarStorageEngines {
	if engines == nil || wake == nil {
		return engines
	}
	return func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
		if host != nil {
			if router, ok := host.Push.(*StorageHintRouter); ok && router != nil {
				push := NewStorageWakePush(router, wake, settings)
				host.Push = push
				host.wrapAuthenticator(func(authenticator Authenticator) Authenticator {
					if store, ok := authenticator.(*StorageAuthenticator); ok && store != nil {
						return &storageWakeAuthenticator{authenticator: store, push: push}
					}
					return authenticator
				})
			}
		}
		return engines(host)
	}
}

// A held store's authenticator, naming each admitted caller's sidecar to the wake's Push: the Principal the store's
// authenticator gives a caller it admits carries the caller's client and its sidecar, bound by the stream's Hello, so
// every client that reaches evs, a lease's maker among them, is known by the sidecar api takes. It answers what the
// store's authenticator answers, and reads revocations as it does, which an engine takes from its host's
// authenticator.
type storageWakeAuthenticator struct {
	authenticator *StorageAuthenticator
	push          *StorageWakePush
}

var _ Authenticator = (*storageWakeAuthenticator)(nil)

// The store's authenticator's answer, the caller's sidecar kept when it is admitted.
func (self *storageWakeAuthenticator) Authenticate(ctx context.Context, audience string, jwt string) (*Principal, error) {
	principal, err := self.authenticator.Authenticate(ctx, audience, jwt)
	if err == nil && principal != nil && principal.SidecarId != nil {
		self.push.keepTarget(Id(principal.ClientId), Id(*principal.SidecarId))
	}
	return principal, err
}

// The store's authenticator's revocation reader (StorageAuthenticator.Check).
func (self *storageWakeAuthenticator) Check(ctx context.Context, principal *Principal) error {
	return self.authenticator.Check(ctx, principal)
}

// The router this wraps: its streams, its stats and its team hints.
func (self *StorageWakePush) Router() *StorageHintRouter {
	return self.router
}

// The router's OpenStream, keeping peer's sidecar for its client, so the client can be asked for while it sleeps.
func (self *StorageWakePush) OpenStream(peer *StoragePeer) (*StorageHintStream, error) {
	stream, err := self.router.OpenStream(peer)
	if err != nil {
		return nil, err
	}
	self.keepTarget(peer.ClientId, peer.SidecarId)
	return stream, nil
}

// Keeps sidecarId as clientId's, named now. The zero id names no one.
func (self *StorageWakePush) keepTarget(clientId Id, sidecarId Id) {
	if clientId == (Id{}) || sidecarId == (Id{}) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keepTargetWithLock(clientId, sidecarId)
}

// See Push and the file header's pick.
func (self *StorageWakePush) Hint(ctx context.Context, clientIds []connect.Id, hint *ClientHint) error {
	return self.hint(ctx, clientIds, hint, nil, nil)
}

// Routes an EVS hint using the matched leases' bindings and rechecks each lease on every wake attempt.
func (self *StorageWakePush) HintEvs(ctx context.Context, clientIds []connect.Id, hint *ClientHint, origins map[Id]Id,
	hasLiveLease func(context.Context, Id, Id) bool,
) error {
	return self.hint(ctx, clientIds, hint, origins, hasLiveLease)
}

// Routes a hint and queues its wake for each sleeping subscriber, if their sidecar is known.
func (self *StorageWakePush) hint(ctx context.Context, clientIds []connect.Id, hint *ClientHint, origins map[Id]Id,
	hasLiveLease func(context.Context, Id, Id) bool,
) error {
	var named map[Id]Id
	if origins == nil {
		// Read before the router's call, which can forget idle clients.
		named = self.keepRouterTargets()
	}
	if err := self.router.Hint(ctx, clientIds, hint); err != nil {
		return err
	}
	if self.wake == nil || hint == nil || !ValidSidecarHintTopic(hint.Topic) {
		return nil
	}
	streamless := self.router.streamlessClients(clientIds)
	for clientId, sidecarId := range origins {
		if slices.Contains(streamless, clientId) {
			continue
		}
		self.keepGiven(clientId, sidecarId, hint, hasLiveLease)
		// a stream that ended since the look above heard nothing of the hint just kept
		self.queueWake(clientId, sidecarId, hint, hasLiveLease)
	}
	for _, clientId := range streamless {
		if origins != nil {
			if sidecarId, ok := origins[clientId]; ok {
				self.queueWake(clientId, sidecarId, hint, hasLiveLease)
			}
			continue
		}
		sidecarId, ok := named[clientId]
		if !ok {
			sidecarId, ok = self.target(clientId)
		}
		if ok {
			self.queueWake(clientId, sidecarId, hint, hasLiveLease)
		}
	}
	return nil
}

// See Push and the file header's pick.
func (self *StorageWakePush) HintSidecars(ctx context.Context, sidecarIds []connect.Id, hint *ClientHint) error {
	return self.hintSidecars(ctx, sidecarIds, hint, nil)
}

// Delivers the hint now and checks any pending wake again before each attempt.
func (self *StorageWakePush) hintSidecars(ctx context.Context, sidecarIds []connect.Id, hint *ClientHint,
	stillNeeded func(context.Context, Id, Id) bool,
) error {
	self.keepRouterTargets()
	if err := self.router.HintSidecars(ctx, sidecarIds, hint); err != nil {
		return err
	}
	if self.wake == nil || hint == nil || !ValidSidecarHintTopic(hint.Topic) {
		return nil
	}
	streaming, streamless := self.router.sidecarStreams(sidecarIds)
	for sidecarId, clientId := range streaming {
		self.keepGiven(clientId, sidecarId, hint, stillNeeded)
		// a stream that ended since the look above heard nothing of the hint just kept
		self.queueWake(clientId, sidecarId, hint, stillNeeded)
	}
	for _, sidecarId := range streamless {
		self.queueWake(Id{}, sidecarId, hint, stillNeeded)
	}
	return nil
}

// A queued wake still belongs to its original binding when it is sent or retried. Once a reconnect completes
// its reset, it covers the wake even if the stream closes again before the next attempt.
func (self *StorageWakePush) queueWake(clientId Id, sidecarId Id, hint *ClientHint,
	hasLiveLease func(context.Context, Id, Id) bool,
) {
	epoch, open := self.router.wakeStreamState(clientId, sidecarId)
	if open {
		return
	}
	self.wake.queueWake(sidecarId, hint.Topic, storageWakePending{
		version: hint.Version,
		stillNeeded: func(ctx context.Context) bool {
			if hasLiveLease != nil {
				if !hasLiveLease(ctx, clientId, sidecarId) {
					return false
				}
			} else if !self.isWakeTarget(clientId, sidecarId) {
				return false
			}
			currentEpoch, open := self.router.wakeStreamState(clientId, sidecarId)
			return !open && currentEpoch <= epoch
		},
	})
}

// Checks whether a current binding contradicts the wake's original client-to-sidecar binding.
func (self *StorageWakePush) isWakeTarget(clientId Id, sidecarId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, found := self.clientTargets[clientId]
	return !found || element.Value.(*storageWakeTarget).sidecarId == sidecarId
}

// How many clients' sidecars are kept, and how many evs hints went unasked for a client nothing had named.
func (self *StorageWakePush) Stats() (targetCount int, unresolvedCount uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.clientTargets), self.unresolvedCount
}

// Keeps what the router's table holds now, each sidecar's newest stream's client, and answers it by client. A client
// kept already stays where it is in the order: only a stream opened through this Push or a request names it anew.
func (self *StorageWakePush) keepRouterTargets() map[Id]Id {
	sidecarClientIds := self.router.streamSidecarClients()
	named := make(map[Id]Id, len(sidecarClientIds))
	if len(sidecarClientIds) == 0 {
		return named
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for sidecarId, clientId := range sidecarClientIds {
		named[clientId] = sidecarId
		if element, ok := self.clientTargets[clientId]; ok {
			element.Value.(*storageWakeTarget).sidecarId = sidecarId
		} else {
			self.keepTargetWithLock(clientId, sidecarId)
		}
	}
	return named
}

// Keeps sidecarId as clientId's, named now; past WakeTargetMaxCount the client named longest ago goes.
func (self *StorageWakePush) keepTargetWithLock(clientId Id, sidecarId Id) {
	if element, ok := self.clientTargets[clientId]; ok {
		element.Value.(*storageWakeTarget).sidecarId = sidecarId
		self.targets.MoveToFront(element)
		return
	}
	if self.targetMaxCount <= 0 {
		return
	}
	for self.targetMaxCount <= self.targets.Len() {
		oldest := self.targets.Back()
		delete(self.clientTargets, oldest.Value.(*storageWakeTarget).clientId)
		self.targets.Remove(oldest)
	}
	self.clientTargets[clientId] = self.targets.PushFront(&storageWakeTarget{clientId: clientId, sidecarId: sidecarId})
}

// clientId's sidecar; false, counted, for a client nothing has named.
func (self *StorageWakePush) target(clientId Id) (Id, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element, ok := self.clientTargets[clientId]
	if !ok {
		self.unresolvedCount += 1
		return Id{}, false
	}
	return element.Value.(*storageWakeTarget).sidecarId, true
}

// A copy of each sidecar's newest stream's client.
func (self *StorageHintRouter) streamSidecarClients() map[Id]Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return maps.Clone(self.sidecarClientIds)
}

// The newest completed reset epoch and whether a stream is open for the client or the sidecar's latest client.
func (self *StorageHintRouter) wakeStreamState(clientId Id, sidecarId Id) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var epoch uint64
	open := false
	for _, id := range [2]Id{clientId, self.sidecarClientIds[sidecarId]} {
		if client := self.clients[id]; client != nil {
			epoch = max(epoch, client.lastResetEpoch)
			open = open || len(client.streams) != 0
		}
	}
	return epoch, open
}

// Those of clientIds with no open stream, each once, in the order named.
func (self *StorageHintRouter) streamlessClients(clientIds []connect.Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	streamless := []Id{}
	seen := map[Id]bool{}
	for _, connectClientId := range clientIds {
		clientId := Id(connectClientId)
		if seen[clientId] {
			continue
		}
		seen[clientId] = true
		if client, ok := self.clients[clientId]; ok && 0 < len(client.streams) {
			continue
		}
		streamless = append(streamless, clientId)
	}
	return streamless
}

// The client of each of sidecarIds that an open stream serves, and those that none does, each once, in the order named:
// one no stream has named, or one whose client has none open.
func (self *StorageHintRouter) sidecarStreams(sidecarIds []connect.Id) (streaming map[Id]Id, streamless []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	streaming, streamless = map[Id]Id{}, []Id{}
	seen := map[Id]bool{}
	for _, connectSidecarId := range sidecarIds {
		sidecarId := Id(connectSidecarId)
		if seen[sidecarId] {
			continue
		}
		seen[sidecarId] = true
		if clientId, ok := self.sidecarClientIds[sidecarId]; ok {
			if client, ok := self.clients[clientId]; ok && 0 < len(client.streams) {
				streaming[sidecarId] = clientId
				continue
			}
		}
		streamless = append(streamless, sidecarId)
	}
	return streaming, streamless
}

// A wake for a store this Sidecar holds: its Send this Sidecar's own SidecarApi.SidecarHint, on its token, its own
// sidecar this device's, read at each wake, so the holder is never asked for, and its clock the Sidecar's. settings
// nil takes the defaults. The caller closes it with the store; it ends with the Sidecar too. While the Sidecar holds no
// token a call fails before it is sent and its wakes wait WakeRetryInterval, as after any failed call.
func (self *Sidecar) StorageWake(settings *SidecarStorageSettings) *StorageWake {
	ctx := self.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	wake, err := NewStorageWake(ctx, &StorageWakeArgs{
		Send: func(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
			if self.sidecarApi == nil {
				return nil, ErrSidecarApiNoToken
			}
			return self.sidecarApi.SidecarHint(ctx, items)
		},
		Settings: settings,
		Clock:    self.clock,
		OwnSidecarId: func() Id {
			if identity := self.currentIdentity(); identity != nil {
				return identity.SidecarId
			}
			return Id{}
		},
	})
	if err != nil {
		// a wake needs only its Send, which this one has; nil wakes no one (StorageWakeEngines, NewStorageWakePush)
		return nil
	}
	return wake
}

// The engines this Sidecar opens a store it holds with, and the wake their Push asks api through: StorageWakeEngines
// over engines with this Sidecar's StorageWake. The storage component opens each store's service with the engines and
// closes the wake with the store (storage_component.go's openStore and closeStore). An island's only subscriber
// is its holder, but its paired mail readers also use the wake.
func (self *Sidecar) storageWakeEngines(engines SidecarStorageEngines, settings *SidecarStorageSettings) (SidecarStorageEngines, *StorageWake) {
	wake := self.StorageWake(settings)
	return StorageWakeEngines(engines, wake, settings), wake
}

// The receiver's paired wake (mail_remote_wake.go): the host Push of the island this device holds, nil while it holds
// none or holds the network store, where every device reads the mail itself and evs hints its subscribers (§15.4).
func (self *Sidecar) mailRemoteWakePush() *StorageWakePush {
	storage := self.storageComponent()
	if storage == nil {
		return nil
	}
	service, network := func() (*StorageService, bool) {
		storage.stateLock.Lock()
		defer storage.stateLock.Unlock()
		return storage.service, storage.network
	}()
	if service == nil || network || service.Host() == nil {
		return nil
	}
	push, _ := service.Host().Push.(*StorageWakePush)
	return push
}

// MailRemoteWakeArgs.Peers for this Sidecar: its island's bit-5 paired devices under its member, a refused one left
// out (PairedPeers), while it holds an island; none otherwise.
func (self *Sidecar) mailRemoteWakePeers() []Id {
	if self.mailRemoteWakePush() == nil {
		return nil
	}
	peers := self.PairedPeers()
	sidecarIds := make([]Id, 0, len(peers))
	for _, peer := range peers {
		sidecarIds = append(sidecarIds, peer.SidecarId)
	}
	return sidecarIds
}

// MailRemoteWakeSend for this Sidecar: MailRemoteWakeHint through its island's Push, which hints a device whose hints
// stream is open and asks api, through this island's StorageWake and POST /sidecar/hint, to wake one whose stream is
// closed. ErrMailRemoteWakeNoIsland while it holds none.
func (self *MailClient) mailRemoteWakeSend(ctx context.Context, sidecarIds []Id, topic string, version uint64) error {
	push := self.sidecar.mailRemoteWakePush()
	wake := self.pairedMailWake()
	if push == nil || wake == nil {
		return ErrMailRemoteWakeNoIsland
	}
	return wake.hintPaired(ctx, push, sidecarIds, topic, version)
}

// A device may unpair or poll while the wake waits for the storage batch or a retry.
func (self *MailRemoteWake) hintPaired(ctx context.Context, push *StorageWakePush, sidecarIds []Id, topic string, version uint64) error {
	ids := make([]connect.Id, 0, len(sidecarIds))
	for _, sidecarId := range sidecarIds {
		ids = append(ids, connect.Id(sidecarId))
	}
	return push.hintSidecars(ctx, ids, MailRemoteWakeHint(topic, version), func(_ context.Context, _, sidecarId Id) bool {
		return self.stillNeeded(sidecarId, version)
	})
}

// The hint a paired wake sends: EVS_HEAD_CHANGED on the member's mailbox topic at version, and nothing else, no body
// and no forced wake, so it carries nothing of the mail (the owner's decision of 2026-12-08 on question
// storage-mail-paired-wake-kind).
func MailRemoteWakeHint(topic string, version uint64) *ClientHint {
	return &ClientHint{
		Topic:   topic,
		Version: version,
		Kind:    uint32(protocol.MessageType_EVS_HEAD_CHANGED),
	}
}
