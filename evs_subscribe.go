// EvsRepo.Subscribe and the client's catch-up (§11.10's lease, renew, epochs, gap and loss rows; R-EVS-2, D-EVS-14,
// FS-12; EVS1-M2-27): what keeps a device's view of the repos it follows current while hints are lossy.
//
//	subscribe  Subscribe takes a ref, or every ref, and up to SubscribeMaxPrefixCount (16) directories or subpaths,
//	           tokenizes them in the ref's current path epoch, keeps the subscription in the evs component's sealed
//	           store, and POSTs /evs/v1/subscriptions until 200, any answer that refuses nothing tried again; a kill
//	           before the 200 leaves the record, which the next start leases again. 5 s after each 200 it rereads the
//	           head fresh, which covers a commit whose evs process read the leases before this lease's write
//	           (§11.10's match row). A refusal that settles, as retryRefusingNothing reads one (evsLeaseRefusalOf),
//	           ends Subscribe with it, and in the rounds waits the hourly resync's SubscribeResyncInterval; the token
//	           exchange's invalid_scope is tried again for ExchangeScopeWaitTimeout first, a grant's way to api's gate
//	renew      a lease over 24 h old is renewed at a random time within the next hour, never because of a reconnect
//	hints      (evs_hint.go) a hint one past the repo's push sequence names the only commit between, and only its ref
//	           is read; a skip, or a sequence that fell, reads every subscribed ref fresh. A wildcard subscription
//	           discovers refs too, using the last successful listing's sequence after a skip and listing all after a
//	           fall. A hint or listing carries no authority: the reads still verify whatever they find
//	resync     a reset that moved a repo's topic catches the repo up at once; every subscribed ref is read fresh
//	           hourly at a random offset, its leases listed and a lost one re-created; the first sync of a repo each
//	           UTC day lists its refs whole (GET .../refs, M6's listing); and as the rounds begin, after an
//	           incomplete reset or after a notice that was dropped, each repo is read once more, a background daemon
//	           first waiting a random 0-10 min
//	epochs     a read showing the ref's current path epoch past a subscription's re-tokenizes its paths and leases them
//	           in the new epoch, then deletes the old epoch's leases (§11.6's leases row)
//	changes    every statement that passes the client's pin of a followed ref raises its change once (ref, version,
//	           the subscribed paths it touched, signer) to the subscription's own callback and to the client's
//	           listeners, MCP sessions and §18's SidecarRepoChangeListener (AddRepoChangeListener), whichever call of
//	           the client verified it: the subscriber's own reads, the client's other reads and writes, the readers
//	           that walk a ref themselves, the mapper's ticks and HeadCheck's catch-up. A change carries the
//	           subscriptions' own paths and what the statement signs, nothing of its content, and a statement this
//	           device ignores under the repo's prefix rules raises none
//	marks      each followed ref keeps a mark, the version through which its changes were raised and C there: the pin
//	           a subscription found, or 0 and C_0 for a ref first pinned after it. Each pin raise of a followed ref
//	           (EvsVerifier.Pin and HeadCheck's catch-up, through notePinned) hands the subscriber the statements its
//	           head carried, at most SubscribeHeldStatementCount a ref, and owes the ref a delivery, which a round
//	           makes from the mark to the pin: the held statements while each chains on from the one before, else
//	           GET .../log walked from where they stop and checked to reach the pin's chain. Past §11.9's catch-up
//	           budget, or where the log fails its checks, is refused for good or does not reach that chain, one gap
//	           change at the pin names every subscribed path; a gap head a raise re-pinned at raises its own gap change
//	           at its version; and a pin a verified reseed lowered below the mark (§11.13) takes the mark down to it
//	           with a gap change. A delivery whose log does not answer is owed again after ReadRetryWait, the mark
//	           kept where it got to; one whose log evs or the token exchange refuses for good raises the gap at once,
//	           the exchange's invalid_scope after ExchangeScopeWaitTimeout of tries (evsDeliveryRetries)
//	wakes      on a phone (SubscribeWakesOnly) a lease that stands while the app is closed wakes it, so only the
//	           subscriptions made to (EvsSubscribeArgs.Wakes) outlive the client: Close deletes the other leases, and
//	           the next start those that a killed process left. An ended one stays stored, marked, until evs has
//	           answered its delete or it has lapsed, so a phone that closes offline deletes it once it is online. A
//	           subscription made to wake is stored as one, and the next Subscribe of the same ref and paths goes on with
//	           it, renewing it where it is over SubscribeRenewAge old, so evs holds the lease throughout
//	pin waits  (evs_subscribe_pin_wait.go) a read or delivery that meets a statement pinned above this device's config
//	           state never waits for the log on the round: its ref is held, the rounds skipping just that ref while
//	           the subscriber's pin waiter waits for the pin within AuthPinWaitTimeout (QD-1202), and the ref is
//	           retried once the log reaches the pin or the bound passes
//
// The subscriber's work runs in rounds (runDue) on one goroutine (run), which Start begins and Close ends; every input
// only queues work and wakes it, so a hint's path and a raise's never wait and do no I/O. A round's I/O holds no lock
// but deliverLock, which serializes deliveries so each change is raised once and in order, and no round waits on one
// ref's pin (the pin waits row). Marks and held statements are memory only: after a restart the marks start at the
// pins, as the listeners, which are memory too, start anew. Paths are this device's plaintext, kept only in the sealed
// store and never logged (I-13).
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The store's directory: subscriptions/<repo_id>, each the repo's subscriptions as JSON, rewritten whole.
const evsSubscriptionDirectory = "subscriptions/"

// A subscription Subscribe refuses before anything is sent: more than SubscribeMaxPrefixCount paths, a path that does
// not split into names, or none of its own refs.
var ErrEvsSubscriptionInvalid = errors.New("evs: subscription invalid")

// One change a subscribed ref saw: a verified statement past this device's pin, or a gap.
type EvsRepoChange struct {
	RepoId Id
	RefId  Id
	// The ref version the statement committed at; on a gap, the version it reaches.
	Version         uint64
	PushId          Id
	SignerSidecarId Id
	// When the signer says it signed the statement, by its own clock; the zero time on a gap.
	SignedAt time.Time
	// The subscribed directories and subpaths the change touched, as the subscriptions named them, sorted.
	Paths []string
	// A subscription of the whole ref matched.
	WholeRef bool
	// Which paths changed up to Version is not known, so every subscribed path is named: a read re-pinned past
	// §11.9's catch-up budget, a delivery's catch-up passed it or met a log that fails its checks, or a verified
	// reseed lowered the pin (see the file header's marks row).
	Gap bool
	// The push moved the ref's path epoch.
	PathEpoch bool
}

// Called with each change, on the subscriber's goroutine. It must not block, and copies what it keeps.
type EvsRepoChangeFunction func(change *EvsRepoChange)

// A subscription's stored form.
type evsSubscriptionRecord struct {
	Id string `json:"id"`
	// Empty for every ref.
	RefId string   `json:"ref_id,omitempty"`
	Paths []string `json:"paths,omitempty"`
	// The epoch its prefixes are in, and each path's prefix in it, by KeyString, "" for the whole ref.
	PathEpoch uint64   `json:"path_epoch"`
	Prefixes  []string `json:"prefixes,omitempty"`
	// When its lease last answered 200; 0 while one is still owed.
	LeasedAtMs int64 `json:"leased_at_ms,omitempty"`
	// Whether a store that a device holds gave that lease, of which the hosted store knows nothing.
	LeasedHeld bool `json:"leased_held,omitempty"`
	// It wakes the closed app (EvsSubscribeArgs.Wakes).
	Wakes bool `json:"wakes,omitempty"`
	// It has ended, and evs hasn't answered the delete of its lease. LeasedAtMs is then when it ended.
	Ended bool `json:"ended,omitempty"`
}

// One subscription as the subscriber holds it.
type evsSubscriptionState struct {
	id     Id
	repoId Id
	// nil: every ref
	refId *Id
	paths []string
	// the epoch the lease is in, and each path's token prefix there
	pathEpoch uint64
	prefixes  []EvsTokenPath
	// zero while a lease is owed: a new subscription, a lost lease, a new epoch
	leasedAt time.Time
	// whether that lease is one of a store a device holds
	leasedHeld bool
	// the renewal's random time once the lease passed SubscribeRenewAge, zero before, and its next try's once one failed
	renewAt time.Time
	// when an owed lease may be tried next, and how many tries in a row failed
	leaseDueAt        time.Time
	leaseFailureCount int
	// the hosted store said that the repo is still to come, and what was there before the lease at the old holder is read
	// (storage_follow.go's hints row); false once a lease stands
	behind bool
	// the first of the token exchange's invalid_scope answers to its lease since its last 200 or final refusal, zero
	// for none: the lease is tried again within ExchangeScopeWaitTimeout of it (lease)
	scopeRefusedAt time.Time
	// Earlier epochs' prefixes to delete once the current epoch's lease lands.
	retiredEpochPrefixes map[uint64][]EvsTokenPath
	callback             EvsRepoChangeFunction
	// read from the store: an earlier process subscribed it, and nothing in this one hears it (storedOf) or has taken it
	// over (takeOver)
	stored bool
	// it wakes the closed app
	wakes bool
	// on a phone, a POST of its lease went out that no answer came to: evs may hold it
	unanswered bool
}

// How long evs keeps a lease that nothing renews (§11.10).
const evsLeaseLife = 7 * 24 * time.Hour

// A lease whose subscription ended, or moved to another epoch. A phone keeps it, stored, until evs has let it go.
type evsEndedLease struct {
	lease *evsSubscriptionView
	// evs lets it lapse evsLeaseLife after this at the latest
	endedAt time.Time
	// a POST of it that went unanswered can still land behind a first delete, so there is a second
	again bool
	// when its delete may be tried, zero for now, and how many tries in a row failed
	dueAt        time.Time
	failureCount int
	sending      bool
}

// Keeps the exact lease scope until the newer lease is confirmed.
func (self *evsSubscriptionState) retireLease(epoch uint64, prefixes []EvsTokenPath) {
	if self.retiredEpochPrefixes == nil {
		self.retiredEpochPrefixes = map[uint64][]EvsTokenPath{}
	}
	self.retiredEpochPrefixes[epoch] = prefixes
}

// Takes the retired scopes for exact, shared-checked cleanup.
func (self *evsSubscriptionState) takeRetiredLeases() []*evsSubscriptionView {
	var retired []*evsSubscriptionView
	for epoch, prefixes := range self.retiredEpochPrefixes {
		retired = append(retired, &evsSubscriptionView{id: self.id, repoId: self.repoId, refId: self.refId, pathEpoch: epoch, prefixes: prefixes})
	}
	self.retiredEpochPrefixes = nil
	return retired
}

// What a round reads of one repo: some refs, or every subscribed ref.
type evsSyncRequest struct {
	refIds    map[Id]bool
	all       bool
	fresh     bool
	discovery evsRefDiscovery
	// not before this, zero for now
	dueAt time.Time
}

// Additional discovery owed by a hint gap or a push reset. An ordinary
// sync lists the repo once per UTC day, as before.
type evsRefDiscovery int

const (
	evsDiscoverDaily evsRefDiscovery = iota
	evsDiscoverMoved
	evsDiscoverAll
)

// Tracks a repo's listing baseline and retry windows independently of reads of named refs.
type evsRefDiscoveryState struct {
	// The last successful listing's sequence and the UTC day of the last full listing.
	sequence uint64
	day      string
	// Protects the new baseline from a listing already in flight at reset.
	epoch uint64
	// A temporary refusal's listing retry time, independent of named reads.
	retryAt time.Time
	// When to try an implicit daily listing again after a final refusal.
	dailyRetryAt time.Time
	// The first invalid_scope in this listing's gate-propagation window.
	scopeRefusedAt time.Time
}

// One followed ref's changes as the subscriber raised them (see the file header's marks row).
type evsRefMark struct {
	// the version through which every change of the ref was raised, and C there
	version uint64
	chain   [sha256.Size]byte
	// statements past version that pin raises carried, by version, at most SubscribeHeldStatementCount
	versionStatements map[uint64]*EvsVerifiedStatement
	// the newest gap head a raise re-pinned at past version, and C there; 0 for none
	gapVersion uint64
	gapChain   [sha256.Size]byte
	// a delivery is owed, not before deliverAt, zero for now
	owed      bool
	deliverAt time.Time
	// the first of the token exchange's invalid_scope answers to its deliveries' log reads since one last went through,
	// zero for none: the delivery is owed again within ExchangeScopeWaitTimeout of it, and raises a gap after
	// (raiseOwed)
	scopeRefusedAt time.Time
}

// A client's subscriptions and catch-up. See the file header.
type evsSubscriber struct {
	client *EvsClient
	// a random duration in [0, limit), which a test fixes
	random func(limit time.Duration) time.Duration

	// serializes store writes, outside stateLock
	writeLock sync.Mutex
	// serializes deliveries, held across their log reads and the calls of callbacks and listeners, never with
	// stateLock (see the file header)
	deliverLock sync.Mutex

	stateLock     sync.Mutex
	loaded        bool
	subscriptions map[Id]*evsSubscriptionState
	syncs         map[Id]*evsSyncRequest
	// each followed ref's mark
	refMarks map[evsRefKey]*evsRefMark
	// each repo's push sequence as the last hint or reset gave it, or the initial listing before any hint
	repoSequences   map[Id]uint64
	repoDiscoveries map[Id]evsRefDiscoveryState
	nextResyncAt    time.Time
	// a full resync owed after an incomplete reset, not before this
	resetResyncAt time.Time
	listeners     map[int]*evsRepoChangeListener
	listenerSeq   int
	// leases of ended subscriptions, which the next round deletes
	endedLeases []*evsEndedLease
	// the POSTs of leases and the DELETEs of ended ones that evs hasn't answered
	underWay *MonitorValue[int]
	// on a phone: Close has begun, and leases nothing more but what wakes the app; and a sign-out has, which leases
	// nothing at all until it is given up (releaseLeases)
	closing  bool
	released bool
	// the run loop's lifetime, and its end
	runCancel context.CancelFunc
	runDone   chan struct{}
	// the client closed, after which no rounds begin: nothing would end them
	closed bool
	wake   chan struct{}
	// rounds done, for a test to wait on
	roundCount *MonitorValue[int]
	// each followed ref held for a pin above this device's config state, its rounds deferred
	// (evs_subscribe_pin_wait.go)
	pinHolds map[evsRefKey]*evsPinHold
	// the pin waiter's lifetime, nil while none runs, and the waiters still running, one but for a last pass, which
	// Close joins; the end of the wait it is in, and the pin that wait is for
	pinWaiterCancel context.CancelFunc
	pinWaits        sync.WaitGroup
	pinWaitCancel   context.CancelFunc
	pinWaitPosition uint64
	// holds released, for a test to wait on
	pinReleaseCount *MonitorValue[int]
	// the version each repo's erasure ref was pinned at, the repos whose pin rose since takeErased, and the wake of
	// the pass that takes what they name out of the cache (evs_mirror_cache_erased.go)
	erasedVersions map[Id]uint64
	erasedRepoIds  map[Id]bool
	erasedWake     chan struct{}
	// whoever else holds copies of what an ERASE names, a device's search cache among them, by listenerSeq
	erasedListeners map[int]func(repoId Id)
}

// A listener of one repo's changes, or every repo's.
type evsRepoChangeListener struct {
	repoId   *Id
	listener EvsRepoChangeFunction
}

// A subscriber of client, with nothing loaded until a call needs it.
func newEvsSubscriber(client *EvsClient) *evsSubscriber {
	return &evsSubscriber{
		client:          client,
		random:          evsRandomDuration,
		subscriptions:   map[Id]*evsSubscriptionState{},
		syncs:           map[Id]*evsSyncRequest{},
		refMarks:        map[evsRefKey]*evsRefMark{},
		repoSequences:   map[Id]uint64{},
		repoDiscoveries: map[Id]evsRefDiscoveryState{},
		listeners:       map[int]*evsRepoChangeListener{},
		wake:            make(chan struct{}, 1),
		roundCount:      NewMonitorValue(0),
		underWay:        NewMonitorValue(0),
		pinHolds:        map[evsRefKey]*evsPinHold{},
		pinReleaseCount: NewMonitorValue(0),
		erasedVersions:  map[Id]uint64{},
		erasedRepoIds:   map[Id]bool{},
		erasedWake:      make(chan struct{}, 1),
	}
}

// A uniform random duration in [0, limit), 0 for a limit that is not positive.
func evsRandomDuration(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	var randomBytes [8]byte
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	cryptorand.Read(randomBytes[:])
	return time.Duration(binary.BigEndian.Uint64(randomBytes[:]) % uint64(limit))
}

// A live subscription, which Close ends.
type EvsSubscription struct {
	cancel func()
}

// Ends the subscription: its record goes, and its leases are deleted on the subscriber's next round.
func (self *EvsSubscription) Close() {
	if self != nil && self.cancel != nil {
		self.cancel()
	}
}

// What Subscribe leases (§11.10; EVS1-M2-27).
type EvsSubscribeArgs struct {
	// The ref's name bytes; nil with no RefId: every ref of the repo.
	RefName []byte
	// The ref's id, for a ref whose name is not a named ref's. Overrides RefName.
	RefId *Id
	// Directories and subpaths, raw names joined by /, at most SubscribeMaxPrefixCount (16); empty: the whole ref. ""
	// names the whole ref too.
	Paths []string
	// The subscription's own changes, beside the client's listeners. nil for none.
	Changes EvsRepoChangeFunction
	// Its lease stands on while the app is closed and wakes it (the file header's wakes row). It goes on with the one
	// that an earlier process left with the same ref and paths.
	Wakes bool
}

// Leases a subscription (see the file header) and answers once its lease answered 200, or once the caller's ctx ended
// with the lease still owed, which the subscriber's rounds keep trying. A refusal that is final (a scope, a cap, an
// invalid request) drops the subscription and is the answer.
func (self *EvsRepo) Subscribe(ctx context.Context, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	return self.client.subscriber.subscribe(ctx, self, args)
}

// Subscribes as EvsRepo.Subscribe does, waiting where GKM does not know the repo or its first reader key yet: a device
// sees a new repo in the config before evs can keep a subscription of it.
func (self *EvsClient) subscribeOnceKeyed(ctx context.Context, repoId Id, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	maxWait := self.settings.SubscribeRetryMaxWait
	wait := min(self.settings.SubscribeRetryMinWait, maxWait)
	for ctx.Err() == nil {
		subscription, err := self.Repo(repoId).Subscribe(ctx, args)
		if !errors.Is(err, ErrGkmNoRepo) && !errors.Is(err, ErrGkmUnavailable) {
			return subscription, err
		}
		select {
		case <-ctx.Done():
		case <-self.clock.After(wait):
		}
		wait += min(wait, maxWait-wait)
	}
	return nil, ctx.Err()
}

// Calls listener with every change of repoId's subscribed refs, or of every repo's with nil, until remove.
func (self *EvsClient) AddRepoChangeListener(repoId *Id, listener EvsRepoChangeFunction) (remove func()) {
	subscriber := self.subscriber
	subscriber.stateLock.Lock()
	defer subscriber.stateLock.Unlock()
	subscriber.listenerSeq += 1
	listenerId := subscriber.listenerSeq
	var repoIdCopy *Id
	if repoId != nil {
		copied := *repoId
		repoIdCopy = &copied
	}
	subscriber.listeners[listenerId] = &evsRepoChangeListener{repoId: repoIdCopy, listener: listener}
	return func() {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		delete(subscriber.listeners, listenerId)
	}
}

// Begins the subscriber's rounds: the stored subscriptions load, every one owed a lease is leased, and the hourly
// resync starts at a random offset. Rounds run until Close. Calling it again does nothing, and calling it after Close
// is errEvsClientClosed: a part that follows the network on a lifetime of its own, such as the app's approval notices,
// may still be at its next lease as the network's client closes.
func (self *EvsClient) StartSubscriptions() error {
	return self.subscriber.start()
}

// Ends and joins the mount workers, the subscription rounds and their pin waiter, ends a look being repeated, and drops
// what reads keep in memory. Their durable records stay for the next start.
func (self *EvsClient) Close() {
	self.looks.end()
	self.stateLock.Lock()
	mounts, _ := self.localTier.(interface{ closeMounts() })
	self.stateLock.Unlock()
	if mounts != nil {
		mounts.closeMounts()
	}
	self.subscriber.stateLock.Lock()
	cancel, done := self.subscriber.runCancel, self.subscriber.runDone
	self.subscriber.runCancel, self.subscriber.runDone, self.subscriber.closed = nil, nil, true
	self.subscriber.stateLock.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	self.subscriber.endPinWaits()
	self.subscriber.endLeasesThatDoNotWake()
	if follow := self.dropFollower(); follow != nil {
		follow.stop()
	}
	if self.sharing != nil {
		self.sharing.close()
	}
}

var errEvsClientClosed = errors.New("evs: the client is closed")

// See StartSubscriptions.
func (self *evsSubscriber) start() error {
	if err := self.load(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	started, err := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false, errEvsClientClosed
		}
		if self.runCancel != nil {
			return false, nil
		}
		self.runCancel, self.runDone = cancel, done
		// what the last run was told of and did not read (evs_hint.go's start row)
		self.queueFullResyncWithLock()
		return true, nil
	}()
	if !started {
		cancel()
		return err
	}
	go self.run(ctx, done)
	return nil
}

// The rounds, each at the next due time or a wake, until ctx ends; done closes then. No round starts once ctx has
// ended, a wake or the due time taken as it ended included, since a round takes the pending deletes off their list
// and moves the resync's and the renewals' times whatever its calls meet, and an ended ctx asks the clock for nothing.
func (self *evsSubscriber) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	// select takes any of its ready cases at random: a wake or the due time taken as ctx ended reads as the end
	for ctx.Err() == nil {
		next := self.runDue(ctx)
		if ctx.Err() != nil {
			// rounds that ended as this one ran ask the clock for nothing
			return
		}
		var timer <-chan time.Time
		if !next.IsZero() {
			timer = ClockAfterAt(self.client.clock, next)
		}
		select {
		case <-ctx.Done():
		case <-self.wake:
		case <-timer:
		}
	}
}

// Wakes the rounds without waiting.
func (self *evsSubscriber) wakeRounds() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Reads the stored subscriptions once, their refs' marks starting at the pins. A file that does not decode is an
// error, never an empty set.
func (self *evsSubscriber) load() error {
	self.stateLock.Lock()
	loaded := self.loaded
	self.stateLock.Unlock()
	if loaded {
		return nil
	}
	entries, err := self.client.args.Store.List(evsSubscriptionDirectory)
	if err != nil {
		return err
	}
	states := []*evsSubscriptionState{}
	// on a phone, what a process that was killed left leased and nothing takes over, and what evs still has to let go
	left := []*evsSubscriptionState{}
	ended := []*evsEndedLease{}
	for _, entry := range entries {
		repoId, err := ParseId(strings.TrimPrefix(entry.Name, evsSubscriptionDirectory))
		if err != nil {
			continue
		}
		data, err := self.readFile(entry.Name)
		if err != nil {
			return err
		}
		records := []*evsSubscriptionRecord{}
		if err := json.Unmarshal(data, &records); err != nil {
			return fmt.Errorf("%w: evs subscriptions", ErrSidecarStoreFailed)
		}
		for _, record := range records {
			state, err := evsSubscriptionStateOf(repoId, record)
			if err != nil {
				return err
			}
			if record.Ended {
				ended = append(ended, &evsEndedLease{lease: state.view(), endedAt: state.leasedAt})
				continue
			}
			if self.client.settings.SubscribeWakesOnly && !state.wakes {
				// one with no answer yet can have reached evs all the same
				state.unanswered = state.leasedAt.IsZero()
				left = append(left, state)
				continue
			}
			states = append(states, state)
		}
	}
	pins := []*EvsPin{}
	if 0 < len(states) {
		if pins, err = self.client.pins.Pins(nil); err != nil {
			return err
		}
	}
	loads := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.loaded {
			return false
		}
		// under the lock: where the client goes over to the hosted store before it, leaseAgain finds none of these to ask
		// for
		held := self.client.http.currentEndpoint().peerAuthenticated
		for _, state := range states {
			if state.leasedHeld != held {
				// the store in use when this was kept is another than now, as where the app ended before the hosted store
				// it had gone over to gave a lease, which a repo still to come there refuses for days
				state.leasedAt, state.leasedHeld = time.Time{}, false
			}
			self.subscriptions[state.id] = state
			self.startMarksWithLock(state, pins)
		}
		self.endedLeases = append(self.endedLeases, ended...)
		for _, state := range left {
			self.endWithLock(state)
		}
		now := self.client.clock.Now()
		for repoId := range self.repoSequences {
			// a notice that came before this device knew what it follows queued nothing
			if self.followsWithLock(repoId) {
				self.queueDiscoveryWithLock(repoId, evsDiscoverAll, true, now)
			}
		}
		self.loaded = true
		return true
	}()
	if loads {
		self.persistReposOf(left)
	}
	return nil
}

// Rewrites the stored subscriptions of each repo of ended. A file that does not rewrite names a phone's as standing,
// and the next start ends it again.
func (self *evsSubscriber) persistReposOf(ended []*evsSubscriptionState) {
	repoIds := map[Id]bool{}
	for _, state := range ended {
		repoIds[state.repoId] = true
	}
	for repoId := range repoIds {
		if err := self.persist(repoId); err != nil {
			self.client.log.Infof("[evs]the ended subscriptions of a repo stay stored until the next start")
		}
	}
}

// On a phone, ends every subscription that does not wake the app and deletes its lease, within SubscribeCloseTimeout; what
// evs hasn't let go by then stays stored. The rounds have ended, a Subscribe under way leases nothing from here on, and
// the POSTs that went out before come in first.
func (self *evsSubscriber) endLeasesThatDoNotWake() {
	settings := self.client.settings
	if !settings.SubscribeWakesOnly {
		return
	}
	ended := []*evsSubscriptionState{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closing = true
		for id, state := range self.subscriptions {
			if !state.wakes {
				ended = append(ended, state)
				delete(self.subscriptions, id)
				self.endWithLock(state)
			}
		}
	}()
	self.persistReposOf(ended)
	if 0 < settings.SubscribeCloseTimeout {
		ctx, cancel := context.WithTimeout(context.Background(), settings.SubscribeCloseTimeout)
		defer cancel()
		self.deleteAllEnded(ctx)
	}
}

// Waits until evs has answered every POST and DELETE under way, false where ctx ends first.
func (self *evsSubscriber) awaitAnswers(ctx context.Context) bool {
	for {
		count, changed := self.underWay.Get()
		if count == 0 {
			return true
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		}
	}
}

// Deletes every ended lease at once, after the POSTs under way.
func (self *evsSubscriber) deleteAllEnded(ctx context.Context) {
	if !self.awaitAnswers(ctx) {
		// a POST can land behind the delete of its lease, which the next start then sends
		return
	}
	endedLeases := func() []*evsEndedLease {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.endedLeases)
	}()
	var deletes sync.WaitGroup
	for _, ended := range endedLeases {
		deletes.Go(func() { self.deleteEnded(ctx, ended) })
	}
	deletes.Wait()
	// a round may have sent one of them
	self.awaitAnswers(ctx)
}

// On a phone that is signing out, deletes every lease it holds, those that wake the app among them, while it still has a
// client to do so, within SubscribeCloseTimeout. The subscriptions stay, and lease nothing until restore, for a sign-out
// that is given up. A daemon's leases stay as they are.
func (self *EvsClient) releaseLeases(ctx context.Context) (restore func()) {
	subscriber, settings := self.subscriber, self.settings
	if !settings.SubscribeWakesOnly || subscriber.load() != nil {
		return func() {}
	}
	repoIds := map[Id]bool{}
	func() {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		subscriber.released = true
		for _, state := range subscriber.subscriptions {
			subscriber.endWithLock(state)
			state.leasedAt, state.renewAt, state.leaseDueAt, state.unanswered = time.Time{}, time.Time{}, time.Time{}, false
			repoIds[state.repoId] = true
		}
	}()
	for repoId := range repoIds {
		subscriber.persist(repoId)
	}
	ctx, cancel := context.WithTimeout(ctx, settings.SubscribeCloseTimeout)
	defer cancel()
	subscriber.deleteAllEnded(ctx)
	return func() {
		func() {
			subscriber.stateLock.Lock()
			defer subscriber.stateLock.Unlock()
			subscriber.released = false
		}()
		subscriber.wakeRounds()
	}
}

// A stored record's state.
func evsSubscriptionStateOf(repoId Id, record *evsSubscriptionRecord) (*evsSubscriptionState, error) {
	refused := fmt.Errorf("%w: an evs subscription", ErrSidecarStoreFailed)
	id, err := ParseId(record.Id)
	if err != nil {
		return nil, refused
	}
	state := &evsSubscriptionState{id: id, repoId: repoId, paths: record.Paths, pathEpoch: record.PathEpoch, wakes: record.Wakes, stored: true}
	if record.RefId != "" {
		refId, err := ParseId(record.RefId)
		if err != nil {
			return nil, refused
		}
		state.refId = &refId
	}
	for _, prefixText := range record.Prefixes {
		prefix, err := parseEvsTokenPathKey(prefixText)
		if err != nil {
			return nil, refused
		}
		state.prefixes = append(state.prefixes, prefix)
	}
	if 0 < record.LeasedAtMs {
		state.leasedAt, state.leasedHeld = time.UnixMilli(record.LeasedAtMs), record.LeasedHeld
	}
	return state, nil
}

// A token path from its KeyString, the empty path from "".
func parseEvsTokenPathKey(text string) (EvsTokenPath, error) {
	if text == "" {
		return EvsTokenPath{}, nil
	}
	tokenPath := EvsTokenPath{}
	for _, component := range strings.Split(text, "/") {
		token, err := ParseEvsToken(component)
		if err != nil {
			return nil, err
		}
		tokenPath = append(tokenPath, token)
	}
	return tokenPath, nil
}

// One file's bytes.
func (self *evsSubscriber) readFile(name string) ([]byte, error) {
	reader, err := self.client.args.Store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Rewrites repoId's subscriptions file from memory, or removes it when none is left.
func (self *evsSubscriber) persist(repoId Id) error {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	records := func() []*evsSubscriptionRecord {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		records := []*evsSubscriptionRecord{}
		add := func(lease *evsSubscriptionView, leasedAt time.Time) *evsSubscriptionRecord {
			record := &evsSubscriptionRecord{Id: lease.id.String(), PathEpoch: lease.pathEpoch}
			if lease.refId != nil {
				record.RefId = lease.refId.String()
			}
			for _, prefix := range lease.prefixes {
				record.Prefixes = append(record.Prefixes, prefix.KeyString())
			}
			if !leasedAt.IsZero() {
				record.LeasedAtMs = leasedAt.UnixMilli()
			}
			records = append(records, record)
			return record
		}
		for _, state := range self.subscriptions {
			if state.repoId != repoId {
				continue
			}
			record := add(state.view(), state.leasedAt)
			record.Paths, record.Wakes = state.paths, state.wakes
			record.LeasedHeld = state.leasedHeld && !state.leasedAt.IsZero()
			if self.client.settings.SubscribeWakesOnly {
				// what waits for the current epoch's lease to land
				for epoch, prefixes := range state.retiredEpochPrefixes {
					retired := state.view()
					retired.pathEpoch, retired.prefixes = epoch, prefixes
					add(retired, self.client.clock.Now()).Ended = true
				}
			}
		}
		if self.client.settings.SubscribeWakesOnly {
			for _, ended := range self.endedLeases {
				if ended.lease.repoId == repoId {
					add(ended.lease, ended.endedAt).Ended = true
				}
			}
		}
		slices.SortFunc(records, func(a *evsSubscriptionRecord, b *evsSubscriptionRecord) int {
			return cmp.Or(strings.Compare(a.Id, b.Id), cmp.Compare(a.PathEpoch, b.PathEpoch))
		})
		return records
	}()
	name := evsSubscriptionDirectory + repoId.String()
	if len(records) == 0 {
		return self.client.args.Store.Remove(name)
	}
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	writer, err := self.client.args.Store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// One subscription an earlier process left in the store.
type evsStoredSubscription struct {
	id Id
	// nil: every ref
	refId *Id
	paths []string
}

// repoId's subscriptions that came from the store: their leases stand at evs, and their callbacks ended with the
// process that made them.
func (self *evsSubscriber) storedOf(repoId Id) ([]*evsStoredSubscription, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stored := []*evsStoredSubscription{}
	for _, state := range self.subscriptions {
		if state.stored && state.repoId == repoId {
			stored = append(stored, &evsStoredSubscription{id: state.id, refId: state.refId, paths: slices.Clone(state.paths)})
		}
	}
	slices.SortFunc(stored, func(a *evsStoredSubscription, b *evsStoredSubscription) int { return a.id.Cmp(b.id) })
	return stored, nil
}

// See EvsRepo.Subscribe.
func (self *evsSubscriber) subscribe(ctx context.Context, repo *EvsRepo, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	maxPrefixCount := self.client.settings.SubscribeMaxPrefixCount
	if args == nil || maxPrefixCount < len(args.Paths) {
		return nil, fmt.Errorf("%w: more than %d paths", ErrEvsSubscriptionInvalid, maxPrefixCount)
	}
	for _, path := range args.Paths {
		if path == "" {
			continue
		}
		if _, err := evsPathNames(path); err != nil {
			return nil, fmt.Errorf("%w: a path that does not split into names", ErrEvsSubscriptionInvalid)
		}
	}
	if err := self.load(); err != nil {
		return nil, err
	}
	state := &evsSubscriptionState{id: NewEvsRepoId(), repoId: repo.repoId, paths: slices.Clone(args.Paths), callback: args.Changes, wakes: args.Wakes}
	epochRefId := Id{}
	if args.RefId != nil || args.RefName != nil {
		refId, err := repo.resolveRefId(ctx, args.RefName, args.RefId)
		if err != nil {
			return nil, err
		}
		state.refId = &refId
		epochRefId = refId
	} else {
		// every ref: leased in main's current epoch, which a PATH_EPOCH on main moves. evs matches the lease of a
		// whole repo (no paths, or an empty one) in every epoch, so commits on refs that stand in another epoch than
		// main's are hinted too; a lease with paths matches only on refs in its own epoch, the others waiting for the
		// hourly resync (QD-953)
		mainRefId, err := repo.resolveRefId(ctx, nil, nil)
		if err != nil {
			return nil, err
		}
		epochRefId = mainRefId
	}
	if args.Wakes {
		if id, renews, ok := self.takeOver(state); ok {
			if renews {
				// one that fails is owed to the rounds, and evs holds the lease it has
				self.lease(ctx, id)
			}
			return &EvsSubscription{cancel: func() { self.unsubscribe(id) }}, nil
		}
	}
	pathEpoch, err := self.currentEpoch(ctx, repo, epochRefId)
	if err != nil {
		return nil, err
	}
	if err := self.tokenizeState(ctx, repo, state, pathEpoch); err != nil {
		return nil, err
	}
	// the marks of the refs it follows start at their pins now: what passes a pin after this raises a change
	pins, err := self.client.pins.Pins(&repo.repoId)
	if err != nil {
		return nil, err
	}
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closing && !state.wakes {
			return true
		}
		self.subscriptions[state.id] = state
		self.startMarksWithLock(state, pins)
		return false
	}()
	if closed {
		return nil, ErrSidecarClosed
	}
	if err := self.persist(repo.repoId); err != nil {
		self.drop(state.id)
		return nil, err
	}
	subscription := &EvsSubscription{cancel: func() { self.unsubscribe(state.id) }}
	for attempt := 0; ; attempt += 1 {
		final, err := self.lease(ctx, state.id)
		if err == nil {
			// The lease scheduled its reread. The rounds may be waiting without a timer.
			self.wakeRounds()
			return subscription, nil
		}
		if final {
			self.unsubscribe(state.id)
			return nil, err
		}
		if self.client.settings.SubscribeRetryCount <= attempt || self.client.http.repoToCome(err) {
			// owed: the rounds keep trying until 200
			self.wakeRounds()
			return subscription, nil
		}
		leaseDueAt := func() time.Time {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return state.leaseDueAt
		}()
		select {
		case <-ctx.Done():
		case <-ClockAfterAt(self.client.clock, leaseDueAt):
		}
		// select takes either of its ready cases at random: the lease's due time taken as ctx ended answers as the end
		// does, the lease owed to the rounds, where a lease on the dead context would read the cancel as final and
		// drop the subscription for good
		if ctx.Err() != nil {
			self.wakeRounds()
			return subscription, nil
		}
	}
}

// Goes on with the subscription that an earlier process left with wanted's repo, ref and paths, wanted's callback on
// it, and answers its id and whether its lease is old enough to renew; false where there is none. Others like it end,
// their lease being the same one.
func (self *evsSubscriber) takeOver(wanted *evsSubscriptionState) (id Id, renews bool, ok bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var taken *evsSubscriptionState
	for _, state := range self.subscriptions {
		if !state.stored || !state.wakes || state.repoId != wanted.repoId || !evsSameRef(state.refId, wanted.refId) || !slices.Equal(state.paths, wanted.paths) {
			continue
		}
		if taken != nil {
			delete(self.subscriptions, state.id)
			continue
		}
		taken = state
	}
	if taken == nil {
		return Id{}, false, false
	}
	taken.stored = false
	taken.callback = wanted.callback
	return taken.id, taken.leasedAt.IsZero() ||
		!self.client.clock.Now().Before(taken.leasedAt.Add(self.client.settings.SubscribeRenewAge)), true
}

// Ends the subscriptions for which ends says so, whichever process made each. It is asked under stateLock.
func (self *evsSubscriber) endEach(ends func(state *evsSubscriptionState) bool) {
	ended := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		ended := []Id{}
		for id, state := range self.subscriptions {
			if ends(state) {
				ended = append(ended, id)
			}
		}
		return ended
	}()
	for _, id := range ended {
		self.unsubscribe(id)
	}
}

// How a lease's failed POST is taken, as retryRefusingNothing takes a push's (§11.10's lease row: the sidecar retries
// until 200): whether it is final, a refusal that settles, and whether it is the token exchange's invalid_scope, final
// only once ExchangeScopeWaitTimeout has passed since the subscription's first (lease). Final are evs's refusals that
// refuse something (a scope, a cap, an invalid request), its 401 twice (ErrEvsUnauthorized), an answer not of §11.20's
// form (ErrEvsReplyInvalid), a subscription Subscribe refuses, and a service token the exchange refused for good or
// that no enrolled client can have (sidecarServiceTokenRefusalOf). Everything else goes again: evs's 429 and 503 that
// refuse nothing, the lb's 502 and 504, which are no answer at all (QD-758), no answer, a request that passed
// RequestTimeout, whose own context's cancel net/http answers, the exchange's 429 and 5xx, a keychain still locked and
// no api yet. The caller's own cancel is final, which lease reads from its context, not from the error.
func evsLeaseRefusalOf(err error) (final bool, scopeRefused bool) {
	switch {
	case errors.Is(err, ErrEvsSubscriptionInvalid), errors.Is(err, ErrEvsUnauthorized), errors.Is(err, ErrEvsReplyInvalid):
		return true, false
	}
	if evsError, ok := EvsErrorOf(err); ok {
		return !evsError.RefusesNothing() && !evsError.OutcomeUnknown, false
	}
	if errors.Is(err, errEvsNoServiceToken) {
		refusal := sidecarServiceTokenRefusalOf(err)
		return refusal.final, refusal.scopeRefused
	}
	return false, false
}

// The ref's current path epoch: from the last verified head, else one head read, which verifies and pins.
func (self *evsSubscriber) currentEpoch(ctx context.Context, repo *EvsRepo, refId Id) (uint64, error) {
	if epoch := self.client.refEpoch(repo.repoId, refId); epoch != nil {
		return max(1, epoch.GetCurrent()), nil
	}
	result, err := repo.read(ctx, refId, nil, 0, false)
	if err != nil {
		return 0, err
	}
	result.objects.close()
	return max(1, result.head.Head.GetPathEpoch().GetCurrent()), nil
}

// Each path's token prefix in epoch, written into state.
func (self *evsSubscriber) tokenizeState(ctx context.Context, repo *EvsRepo, state *evsSubscriptionState, epoch uint64) error {
	prefixes, err := self.tokenizePaths(ctx, repo, state.paths, epoch)
	if err != nil {
		return err
	}
	state.pathEpoch = epoch
	state.prefixes = prefixes
	return nil
}

// Each path's token prefix in epoch, the empty path for "".
func (self *evsSubscriber) tokenizePaths(ctx context.Context, repo *EvsRepo, paths []string, epoch uint64) ([]EvsTokenPath, error) {
	keys := newEvsReadKeys(repo)
	prefixes := []EvsTokenPath{}
	for _, path := range paths {
		if path == "" {
			prefixes = append(prefixes, EvsTokenPath{})
			continue
		}
		names, err := evsPathNames(path)
		if err != nil {
			return nil, err
		}
		pathKey, err := keys.path(ctx, epoch)
		if err != nil {
			return nil, err
		}
		tokenPath, err := EvsPathTokens(pathKey, names)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, tokenPath)
	}
	return prefixes, nil
}

// Drops a subscription from memory, and the marks of the refs no other subscription follows.
func (self *evsSubscriber) drop(id Id) *evsSubscriptionState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.subscriptions[id]
	delete(self.subscriptions, id)
	for key := range self.refMarks {
		if !self.followsRefWithLock(key.repoId, key.refId) {
			delete(self.refMarks, key)
		}
	}
	return state
}

// Whether a subscription follows the ref: its own, or every ref of its repo.
func (self *evsSubscriber) followsRefWithLock(repoId Id, refId Id) bool {
	for _, state := range self.subscriptions {
		if state.repoId == repoId && (state.refId == nil || *state.refId == refId) {
			return true
		}
	}
	return false
}

// Whether the rounds run and a subscription of the whole ref has its lease: what moves the ref then reaches this client.
func (self *evsSubscriber) followsWhole(repoId Id, refId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runCancel == nil {
		return false
	}
	for _, state := range self.subscriptions {
		if state.repoId == repoId && (state.refId == nil || *state.refId == refId) && len(state.paths) == 0 && !state.leasedAt.IsZero() {
			return true
		}
	}
	return false
}

// Whether the rounds run.
func (self *evsSubscriber) running() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.runCancel != nil
}

// Each ref a subscription follows that holds no mark yet starts its mark at its pin among pins, so the changes raised
// for it are those that pass the pin from now on. A ref with no pin there starts at C_0 once one is raised.
func (self *evsSubscriber) startMarksWithLock(state *evsSubscriptionState, pins []*EvsPin) {
	for _, pin := range pins {
		if pin.RepoId != state.repoId || (state.refId != nil && *state.refId != pin.RefId) {
			continue
		}
		key := evsRefKey{repoId: pin.RepoId, refId: pin.RefId}
		if self.refMarks[key] == nil {
			self.refMarks[key] = &evsRefMark{version: pin.Version, chain: pin.Chain, versionStatements: map[uint64]*EvsVerifiedStatement{}}
		}
	}
}

// The subscriber raises changes from the verified push, inline changes, covering prefixes and chain.
// Keep those without either copy of the signature. The head and its caller retain the full statement.
func evsDeliveryStatement(verified *EvsVerifiedStatement) *EvsVerifiedStatement {
	if verified.Statement.Bytes == nil && verified.Statement.Signed == nil {
		return verified
	}
	change := *verified.Statement
	change.Bytes, change.Signed = nil, nil
	held := *verified
	held.Statement = &change
	return &held
}

// A head the client's pin of its ref was raised to, or that the pin stands past on its history: what EvsVerifier.Pin
// and HeadCheck's catch-up hand the subscriber. For a ref a subscription follows, the statements the head carried
// past the ref's mark are held for its delivery, a gap head is noted, and a delivery is owed (see the file header's
// marks row). It does no I/O and never blocks. A nil subscriber, a client built without one, notes nothing.
func (self *evsSubscriber) notePinned(head *EvsVerifiedHead) {
	if self == nil || head == nil {
		return
	}
	if head.RefId == EvsErasureRefId(head.RepoId) {
		self.noteErased(head.RepoId, head.Version)
	}
	owed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.followsRefWithLock(head.RepoId, head.RefId) {
			return false
		}
		key := evsRefKey{repoId: head.RepoId, refId: head.RefId}
		mark := self.refMarks[key]
		if mark == nil {
			// a ref first pinned since a subscription began to follow it: all of its history passes the pin now
			mark = &evsRefMark{chain: EvsChainStart(head.RepoId, head.RefId), versionStatements: map[uint64]*EvsVerifiedStatement{}}
			self.refMarks[key] = mark
		}
		if head.Version <= mark.version {
			return false
		}
		if head.Gap {
			// the statements a gap head carries are each checked alone and hold no chain: its gap change covers them
			if mark.gapVersion < head.Version {
				mark.gapVersion, mark.gapChain = head.Version, head.Chain
			}
		} else {
			for _, statement := range head.Statements {
				_, held := mark.versionStatements[statement.Version]
				if statement.Version <= mark.version || held || statement.Statement == nil {
					continue
				}
				if self.client.settings.SubscribeHeldStatementCount <= len(mark.versionStatements) {
					// the delivery reads the rest from the log
					break
				}
				mark.versionStatements[statement.Version] = evsDeliveryStatement(statement)
			}
		}
		mark.owed = true
		mark.deliverAt = time.Time{}
		return true
	}()
	if owed {
		self.wakeRounds()
	}
}

// Calls listener with a repo each time a pin of its erasure ref rises, whichever call of the client raised it, until
// remove. The listener does no I/O and never blocks.
func (self *EvsClient) addErasedListener(listener func(repoId Id)) (remove func()) {
	subscriber := self.subscriber
	subscriber.stateLock.Lock()
	defer subscriber.stateLock.Unlock()
	subscriber.listenerSeq += 1
	listenerId := subscriber.listenerSeq
	if subscriber.erasedListeners == nil {
		subscriber.erasedListeners = map[int]func(repoId Id){}
	}
	subscriber.erasedListeners[listenerId] = listener
	return func() {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		delete(subscriber.erasedListeners, listenerId)
	}
}

// A pin of repoId's erasure ref at version: one past the last wakes the pass over the cache, and tells the listeners.
func (self *evsSubscriber) noteErased(repoId Id, version uint64) {
	rose, listeners := func() (bool, []func(repoId Id)) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if version <= self.erasedVersions[repoId] {
			return false, nil
		}
		self.erasedVersions[repoId] = version
		self.erasedRepoIds[repoId] = true
		return true, slices.Collect(maps.Values(self.erasedListeners))
	}()
	if rose {
		select {
		case self.erasedWake <- struct{}{}:
		default:
		}
		for _, listener := range listeners {
			listener(repoId)
		}
	}
}

// The repos whose erasure ref's pin rose since the last call.
func (self *evsSubscriber) takeErased() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoIds := slices.Collect(maps.Keys(self.erasedRepoIds))
	clear(self.erasedRepoIds)
	return repoIds
}

// Ends a subscription: its record goes now, and its leases, those no other subscription still leases, at the next
// round, a delete that fails being left to the leases' 7-day life. On a phone the record goes with evs's answer to the
// delete (deleteEnded).
func (self *evsSubscriber) unsubscribe(id Id) {
	state := self.drop(id)
	if state == nil {
		return
	}
	ends := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return 0 < len(self.endWithLock(state))
	}()
	self.persist(state.repoId)
	if ends {
		self.wakeRounds()
	}
}

// Ends state's leases, the retired epochs' among them, and answers them.
func (self *evsSubscriber) endWithLock(state *evsSubscriptionState) []*evsEndedLease {
	if !state.leasedAt.IsZero() || state.unanswered {
		state.retireLease(state.pathEpoch, state.prefixes)
	}
	return self.endLeasesWithLock(state.takeRetiredLeases(), state.unanswered)
}

// Hands leases to the rounds that delete them, and answers them. again is for leases that evs may have made without an
// answer reaching this device.
func (self *evsSubscriber) endLeasesWithLock(leases []*evsSubscriptionView, again bool) []*evsEndedLease {
	ended := []*evsEndedLease{}
	for _, lease := range leases {
		ended = append(ended, &evsEndedLease{lease: lease, endedAt: self.client.clock.Now(), again: again})
	}
	self.endedLeases = append(self.endedLeases, ended...)
	return ended
}

// Deletes an ended lease, but for the prefixes that a subscription leases now. On a phone it is forgotten once evs has
// answered or it has lapsed, and tried again until then; elsewhere this one try is all.
func (self *evsSubscriber) deleteEnded(ctx context.Context, ended *evsEndedLease) {
	sends := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if ended.sending || !slices.Contains(self.endedLeases, ended) {
			return false
		}
		ended.sending = true
		self.underWay.Update(func(count int) int { return count + 1 })
		return true
	}()
	if !sends {
		return
	}
	lease, settings := ended.lease, self.client.settings
	prefixes := self.unsharedPrefixes(lease)
	err := self.deleteLeases(ctx, lease.repoId, lease.refId, lease.pathEpoch, prefixes)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		defer self.underWay.Update(func(count int) int { return count - 1 })
		ended.sending = false
		now := self.client.clock.Now()
		answered := err == nil || evsLeaseGone(err)
		if settings.SubscribeWakesOnly && 0 < len(prefixes) {
			if answered {
				self.leaseAgainWithLock(lease, prefixes)
			}
			if !answered && now.Before(ended.endedAt.Add(evsLeaseLife)) {
				ended.failureCount += 1
				ended.dueAt = now.Add(min(settings.SubscribeRetryMinWait<<min(16, ended.failureCount-1), settings.SubscribeRetryMaxWait))
				return
			}
			if answered && ended.again {
				ended.again = false
				ended.dueAt = now.Add(settings.SubscribeRetryMinWait)
				return
			}
		}
		self.endedLeases = slices.DeleteFunc(self.endedLeases, func(other *evsEndedLease) bool { return other == ended })
	}()
	if settings.SubscribeWakesOnly {
		if err := self.persist(lease.repoId); err != nil {
			self.client.log.Infof("[evs]an ended subscription stays stored until the next start")
		}
	}
}

// Owes the lease of every subscription that came to lease one of prefixes while its delete was under way.
func (self *evsSubscriber) leaseAgainWithLock(deleted *evsSubscriptionView, prefixes []EvsTokenPath) {
	for _, state := range self.subscriptions {
		if state.repoId != deleted.repoId || state.pathEpoch != deleted.pathEpoch || !evsSameRef(state.refId, deleted.refId) {
			continue
		}
		leased := state.prefixes
		if len(leased) == 0 {
			leased = []EvsTokenPath{{}}
		}
		if slices.ContainsFunc(leased, func(prefix EvsTokenPath) bool { return slices.ContainsFunc(prefixes, prefix.Equal) }) {
			state.leasedAt, state.leaseDueAt = time.Time{}, time.Time{}
		}
	}
}

// Whether evs's answer to a delete says that there is no lease: its repo is gone, or on its way.
func evsLeaseGone(err error) bool {
	evsError, ok := EvsErrorOf(err)
	if !ok || evsError.OutcomeUnknown {
		return false
	}
	switch evsError.Code {
	case protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED,
		protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING:
		return true
	}
	return false
}

// The prefixes no other subscription of the same repo, ref and epoch leases: what a delete of an ended one's may take.
func (self *evsSubscriber) unsharedPrefixes(ended *evsSubscriptionView) []EvsTokenPath {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prefixes := ended.prefixes
	if self.released {
		// a sign-out keeps the subscriptions until it is through, and none of their leases
		if len(prefixes) == 0 {
			return []EvsTokenPath{{}}
		}
		return prefixes
	}
	if len(prefixes) == 0 {
		// A whole-ref lease needs an explicit empty prefix in an exact DELETE.
		prefixes = []EvsTokenPath{{}}
	}
	unshared := []EvsTokenPath{}
	for _, prefix := range prefixes {
		shared := false
		for _, other := range self.subscriptions {
			if other.id == ended.id || other.repoId != ended.repoId || other.pathEpoch != ended.pathEpoch || !evsSameRef(other.refId, ended.refId) {
				continue
			}
			otherPrefixes := other.prefixes
			if len(otherPrefixes) == 0 {
				otherPrefixes = []EvsTokenPath{{}}
			}
			shared = shared || slices.ContainsFunc(otherPrefixes, prefix.Equal)
		}
		if !shared {
			unshared = append(unshared, prefix)
		}
	}
	return unshared
}

// Whether two subscriptions name the same ref, every ref included.
func evsSameRef(a *Id, b *Id) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// The client went over from a store a device holds to the hosted one, which has none of its leases: each is asked for at once,
// and its reread shows what came meanwhile. A held store's hints stream has that done as it opens (holderHintsOpened), and
// the hosted store opens none. It never blocks.
func (self *evsSubscriber) leaseAgain() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, state := range self.subscriptions {
			state.leasedAt, state.renewAt, state.leaseDueAt = time.Time{}, time.Time{}, time.Time{}
			state.leaseFailureCount = 0
		}
	}()
	self.wakeRounds()
}

// One POST /evs/v1/subscriptions of a subscription's lease. On 200 the lease's time is kept, its reread queued for
// SubscribeRereadDelay on, and an older epoch's leases deleted. On any other answer the next try waits, doubling from
// SubscribeRetryMinWait to SubscribeRetryMaxWait, or, after a final refusal (evsLeaseRefusalOf), the hourly resync's
// SubscribeResyncInterval, which that cap does not shorten (§11.10's gap and loss rows: a lease is re-created at the
// next hourly resync). The exchange's invalid_scope is tried again within ExchangeScopeWaitTimeout of the
// subscription's first, its last try at the window's end, and is final after it. Answers whether the refusal was
// final, and the error: nil once the lease answered 200, or where the subscription has moved or ended, or the client went
// over to another store meanwhile, which is asked in the next round.
func (self *evsSubscriber) lease(ctx context.Context, id Id) (bool, error) {
	// whether an earlier POST already went unanswered
	unanswered := false
	attempted := func() *evsSubscriptionView {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state := self.subscriptions[id]
		if state == nil || self.released || self.closing && !state.wakes {
			return nil
		}
		unanswered, state.unanswered = state.unanswered, self.client.settings.SubscribeWakesOnly
		self.underWay.Update(func(count int) int { return count + 1 })
		return state.view()
	}()
	if attempted == nil {
		return false, nil
	}
	endpoint := self.client.http.currentEndpoint()
	err := self.client.http.callMessage(ctx, &evsCall{
		route:  "POST /evs/v1/subscriptions",
		method: http.MethodPost,
		path:   "/evs/v1/subscriptions",
		repoId: attempted.repoId,
		role:   evsScopeRead,
		body:   evsSubscriptionRequestOf(attempted.repoId, attempted.refId, attempted.pathEpoch, attempted.prefixes),
	}, nil)
	toCome := self.client.http.repoToCome(err)
	now := self.client.clock.Now()
	settings := self.client.settings
	var retired []*evsEndedLease
	obsolete := false
	final := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		defer self.underWay.Update(func(count int) int { return count - 1 })
		state := self.subscriptions[id]
		if state == nil {
			obsolete = true
			if err == nil {
				// An in-flight request can create a lease after Close removed it.
				retired = self.endLeasesWithLock([]*evsSubscriptionView{attempted}, false)
			}
			return
		}
		if attempted.pathEpoch != state.pathEpoch {
			// The response says nothing about the current epoch. An accepted
			// old lease can be deleted after the new one has answered 200.
			obsolete = true
			if err == nil {
				if state.leasedAt.IsZero() {
					state.retireLease(attempted.pathEpoch, attempted.prefixes)
				} else {
					retired = self.endLeasesWithLock([]*evsSubscriptionView{attempted}, false)
				}
			}
			return
		}
		if self.client.http.leftStore(endpoint) && (err == nil || ctx.Err() == nil) {
			// the store left gave it, or refused it, as with the moved answer that brought the client over: the one in use now
			// is asked for its own in the next round, and was never sent this one
			obsolete = true
			state.unanswered = unanswered
			if err != nil {
				state.leaseDueAt, state.leaseFailureCount, state.scopeRefusedAt = time.Time{}, 0, time.Time{}
			}
			return
		}
		if err != nil {
			state.leaseFailureCount += 1
			wait := min(settings.SubscribeRetryMinWait<<min(16, state.leaseFailureCount-1), settings.SubscribeRetryMaxWait)
			var scopeRefused bool
			final, scopeRefused = evsLeaseRefusalOf(err)
			if final || errors.Is(err, errEvsNoServiceToken) {
				// evs refused this one, or was never sent it
				state.unanswered = unanswered
			}
			// a repo whose store still moves up is asked for again as one that did not answer, so its lease stands soon
			// after it came
			final = final && !toCome
			if toCome && !state.behind {
				// the same ask leased it at the store left, as the lease that stands there now is read after once
				state.behind = true
				self.queueRereadWithLock(state, now.Add(settings.SubscribeRereadDelay))
			}
			if scopeRefused {
				if state.scopeRefusedAt.IsZero() {
					state.scopeRefusedAt = now
				}
				left := state.scopeRefusedAt.Add(settings.ExchangeScopeWaitTimeout).Sub(now)
				final = left <= 0
				wait = min(wait, left)
			}
			if ctx.Err() != nil {
				// the caller's own cancel, never a request's own RequestTimeout, which is no answer
				final = true
			}
			if final {
				// final for now: asked again at the hourly resync's pace, and a new window for a grant then
				wait = settings.SubscribeResyncInterval
				state.scopeRefusedAt = time.Time{}
			}
			state.leaseDueAt = now.Add(wait)
			if !state.leasedAt.IsZero() {
				// a renewal, whose lease stands meanwhile: its next try waits as an owed one's does, since a renewal still due
				// would be asked for again as soon as each round ends
				state.renewAt = state.leaseDueAt
			}
			return
		}
		state.leasedAt, state.leasedHeld = now, endpoint.peerAuthenticated
		state.renewAt = time.Time{}
		state.leaseDueAt = time.Time{}
		state.leaseFailureCount = 0
		state.behind = false
		state.scopeRefusedAt = time.Time{}
		state.unanswered = false
		retired = self.endLeasesWithLock(state.takeRetiredLeases(), false)
		self.queueRereadWithLock(state, now.Add(settings.SubscribeRereadDelay))
	}()
	if !obsolete {
		if err != nil {
			return final, err
		}
		if err := self.persist(attempted.repoId); err != nil {
			return false, err
		}
	}
	for _, ended := range retired {
		self.deleteEnded(ctx, ended)
	}
	return false, nil
}

// Queues the read of what a subscription follows, due at dueAt, for what came before its lease stood. Under stateLock.
func (self *evsSubscriber) queueRereadWithLock(state *evsSubscriptionState, dueAt time.Time) {
	if state.refId == nil {
		self.queueDiscoveryWithLock(state.repoId, evsDiscoverMoved, true, dueAt)
	} else {
		self.queueSyncWithLock(state.repoId, state.refId, true, dueAt)
	}
}

// A lease request's body: no prefix for a subscription of the whole ref, else its prefixes, an empty one standing
// for the whole ref.
func evsSubscriptionRequestOf(repoId Id, refId *Id, pathEpoch uint64, prefixes []EvsTokenPath) *protocol.EvsSubscriptionRequest {
	request := &protocol.EvsSubscriptionRequest{RepoId: repoId.Bytes(), PathEpoch: pathEpoch}
	if refId != nil {
		request.RefId = refId.Bytes()
	}
	for _, prefix := range prefixes {
		request.Prefixes = append(request.Prefixes, prefix.Proto())
	}
	return request
}

// DELETE /evs/v1/subscriptions of the caller's leases on a ref in epoch: the prefixes named, nothing when none is.
// A failure is left to the leases' 7-day life, but on a phone (deleteEnded).
func (self *evsSubscriber) deleteLeases(ctx context.Context, repoId Id, refId *Id, epoch uint64, prefixes []EvsTokenPath) error {
	if len(prefixes) == 0 {
		return nil
	}
	request := evsSubscriptionRequestOf(repoId, refId, epoch, prefixes)
	err := self.client.http.callMessage(ctx, &evsCall{
		route:  "DELETE /evs/v1/subscriptions",
		method: http.MethodDelete,
		path:   "/evs/v1/subscriptions",
		repoId: repoId,
		role:   evsScopeRead,
		body:   request,
	}, nil)
	if err != nil {
		self.client.log.Infof("[evs]a lease delete went unanswered; the lease lapses in 7 d")
	}
	return err
}

// Queues a read of refId of repoId, or of every subscribed ref with nil, at dueAt (zero for now). An earlier due
// time, a wider set or fresh wins over what is queued.
func (self *evsSubscriber) queueSyncWithLock(repoId Id, refId *Id, fresh bool, dueAt time.Time) {
	request := self.syncs[repoId]
	if request == nil {
		request = &evsSyncRequest{refIds: map[Id]bool{}, dueAt: dueAt}
		self.syncs[repoId] = request
	} else if dueAt.Before(request.dueAt) {
		request.dueAt = dueAt
	}
	if refId == nil {
		request.all = true
	} else {
		request.refIds[*refId] = true
	}
	request.fresh = request.fresh || fresh
}

// Keep the strongest requested discovery when hints arrive during a read or
// while a previously refused listing waits for its retry.
func (self *evsSubscriber) queueDiscoveryWithLock(repoId Id, discovery evsRefDiscovery, fresh bool, dueAt time.Time) {
	self.queueSyncWithLock(repoId, nil, fresh, dueAt)
	request := self.syncs[repoId]
	request.discovery = max(request.discovery, discovery)
}

// Clears the listing baseline and advances the epoch so an in-flight listing cannot restore it.
func (self *evsSubscriber) invalidateDiscoveryWithLock(repoId Id) {
	state := self.repoDiscoveries[repoId]
	state.sequence = 0
	state.day = ""
	state.dailyRetryAt = time.Time{}
	state.epoch++
	self.repoDiscoveries[repoId] = state
}

// Whether repoId has a subscription.
func (self *evsSubscriber) followsWithLock(repoId Id) bool {
	for _, state := range self.subscriptions {
		if state.repoId == repoId {
			return true
		}
	}
	return false
}

// One round at the clock's now: owed leases, renewals, the hourly resync and an incomplete reset's, then the reads
// due, delivering verified changes from a read where possible, then the changes still owed.
// Answers when the next work is due, zero for none.
func (self *evsSubscriber) runDue(ctx context.Context) time.Time {
	defer self.roundCount.Update(func(count int) int { return count + 1 })
	if self.load() != nil {
		return self.client.clock.Now().Add(self.client.settings.SubscribeRetryMaxWait)
	}
	now := self.client.clock.Now()
	settings := self.client.settings
	leaseIds := []Id{}
	resyncRepoIds := []Id{}
	resyncDiscovery := evsDiscoverMoved
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, state := range self.subscriptions {
			if state.leasedAt.IsZero() {
				if !now.Before(state.leaseDueAt) {
					leaseIds = append(leaseIds, state.id)
				}
				continue
			}
			if state.renewAt.IsZero() && !now.Before(state.leasedAt.Add(settings.SubscribeRenewAge)) {
				// once over 24 h old, at a random time within the next hour (§11.10's renew row)
				state.renewAt = now.Add(self.random(settings.SubscribeRenewWindow))
			}
			if !state.renewAt.IsZero() && !now.Before(state.renewAt) {
				leaseIds = append(leaseIds, state.id)
			}
		}
		if len(self.subscriptions) == 0 {
			// nothing to resync, and no timer: the rounds wait for a subscription's wake
			self.nextResyncAt = time.Time{}
			return
		}
		if self.nextResyncAt.IsZero() {
			// hourly at a random offset (§11.10's gap row)
			self.nextResyncAt = now.Add(self.random(settings.SubscribeResyncInterval))
		}
		resetDue := !self.resetResyncAt.IsZero() && !now.Before(self.resetResyncAt)
		if !now.Before(self.nextResyncAt) || resetDue {
			if resetDue {
				resyncDiscovery = evsDiscoverAll
			}
			if !now.Before(self.nextResyncAt) {
				self.nextResyncAt = now.Add(settings.SubscribeResyncInterval)
			}
			self.resetResyncAt = time.Time{}
			for _, state := range self.subscriptions {
				if !slices.Contains(resyncRepoIds, state.repoId) {
					resyncRepoIds = append(resyncRepoIds, state.repoId)
				}
			}
		}
	}()
	for _, id := range leaseIds {
		self.lease(ctx, id)
	}
	endedLeases := func() []*evsEndedLease {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.DeleteFunc(slices.Clone(self.endedLeases), func(ended *evsEndedLease) bool { return now.Before(ended.dueAt) })
	}()
	for _, ended := range endedLeases {
		self.deleteEnded(ctx, ended)
	}
	for _, repoId := range resyncRepoIds {
		self.resyncLeases(ctx, repoId)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if resyncDiscovery == evsDiscoverAll {
				self.invalidateDiscoveryWithLock(repoId)
			}
			self.queueDiscoveryWithLock(repoId, resyncDiscovery, true, time.Time{})
		}()
	}
	for _, repoId := range self.dueSyncs(now) {
		self.syncRepo(ctx, repoId)
	}
	// the reads above and every other call's raises since owe these; a raise during them owes the next round
	for _, key := range self.dueMarks(self.client.clock.Now()) {
		self.raiseOwed(ctx, key, false)
	}
	return self.nextDue()
}

// The repos whose queued reads are due at now, their requests kept until the read takes them.
func (self *evsSubscriber) dueSyncs(now time.Time) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoIds := []Id{}
	for repoId, request := range self.syncs {
		if !now.Before(request.dueAt) {
			repoIds = append(repoIds, repoId)
		}
	}
	slices.SortFunc(repoIds, func(a Id, b Id) int { return strings.Compare(a.String(), b.String()) })
	return repoIds
}

// The followed refs owed a delivery at now, in order, but for those held for a pin, which wait for their release.
func (self *evsSubscriber) dueMarks(now time.Time) []evsRefKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := []evsRefKey{}
	for key, mark := range self.refMarks {
		if mark.owed && !now.Before(mark.deliverAt) && !self.heldForPinWithLock(key) {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a evsRefKey, b evsRefKey) int {
		if c := a.repoId.Cmp(b.repoId); c != 0 {
			return c
		}
		return a.refId.Cmp(b.refId)
	})
	return keys
}

// When the next work is due: a lease, a renewal, a queued read, the resyncs, a delivery, but for a held ref's, whose
// release wakes the rounds. Zero for none, with no subscription.
func (self *evsSubscriber) nextDue() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.released {
		// the sign-out deletes what there is, and wakes the rounds if it is given up
		return time.Time{}
	}
	next := time.Time{}
	earlier := func(at time.Time) {
		if !at.IsZero() && (next.IsZero() || at.Before(next)) {
			next = at
		}
	}
	for _, ended := range self.endedLeases {
		earlier(ended.dueAt)
		if ended.dueAt.IsZero() {
			earlier(self.client.clock.Now())
		}
	}
	if len(self.subscriptions) == 0 {
		return next
	}
	earlier(self.nextResyncAt)
	earlier(self.resetResyncAt)
	for _, state := range self.subscriptions {
		switch {
		case state.leasedAt.IsZero():
			earlier(state.leaseDueAt)
			if state.leaseDueAt.IsZero() {
				earlier(self.client.clock.Now())
			}
		case !state.renewAt.IsZero():
			earlier(state.renewAt)
		default:
			earlier(state.leasedAt.Add(self.client.settings.SubscribeRenewAge))
		}
	}
	for _, request := range self.syncs {
		earlier(request.dueAt)
		if request.dueAt.IsZero() {
			earlier(self.client.clock.Now())
		}
	}
	for key, mark := range self.refMarks {
		if !mark.owed || self.heldForPinWithLock(key) {
			continue
		}
		earlier(mark.deliverAt)
		if mark.deliverAt.IsZero() {
			earlier(self.client.clock.Now())
		}
	}
	return next
}

// The hourly resync's lease half (§11.10's loss row): the caller's live leases on the repo, and every subscription
// whose lease is not among them owed one again. A listing that does not answer re-creates nothing: the reads still
// run, and the next resync tries again.
func (self *evsSubscriber) resyncLeases(ctx context.Context, repoId Id) {
	reply := &protocol.EvsSubscriptionsReply{}
	err := self.client.http.callMessage(ctx, &evsCall{
		route:  "GET /evs/v1/subscriptions",
		method: http.MethodGet,
		path:   "/evs/v1/subscriptions?repo_id=" + evsUrlId(repoId),
		repoId: repoId,
		role:   evsScopeRead,
		retry:  true,
	}, reply)
	if err != nil {
		return
	}
	live := map[string]bool{}
	for _, subscription := range reply.GetSubscriptions() {
		prefix, err := ParseEvsTokenPath(subscription.GetPrefix().GetToken())
		if err != nil {
			continue
		}
		live[evsLeaseKey(subscription.GetRefId(), subscription.GetPathEpoch(), prefix)] = true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, state := range self.subscriptions {
		if state.repoId != repoId || state.leasedAt.IsZero() {
			continue
		}
		var refBytes []byte
		if state.refId != nil {
			refBytes = state.refId.Bytes()
		}
		prefixes := state.prefixes
		if len(prefixes) == 0 {
			prefixes = []EvsTokenPath{{}}
		}
		for _, prefix := range prefixes {
			if !live[evsLeaseKey(refBytes, state.pathEpoch, prefix)] {
				state.leasedAt = time.Time{}
				state.leaseDueAt = time.Time{}
				break
			}
		}
	}
}

// One lease's identity as a listing names it.
func evsLeaseKey(refId []byte, epoch uint64, prefix EvsTokenPath) string {
	return fmt.Sprintf("%x|%d|%s", refId, epoch, prefix.KeyString())
}

// The reads queued for repoId: each ref asked, or every subscribed ref (a whole repo's subscription listing the repo's
// refs), each verified and pinned, which owes the ref's changes (notePinned); a ref whose current epoch moved past a
// subscription's re-tokenizes it. A read that fails is queued again after ReadRetryWait, but for one withheld for a
// statement pinned above this device's config state, which holds its ref, and a held ref's read, which waits for its
// release, every other ref's going on (evs_subscribe_pin_wait.go).
func (self *evsSubscriber) syncRepo(ctx context.Context, repoId Id) {
	request := func() *evsSyncRequest {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		request := self.syncs[repoId]
		delete(self.syncs, repoId)
		return request
	}()
	if request == nil {
		return
	}
	repo := self.client.Repo(repoId)
	refIds, err := self.refsToRead(ctx, repo, request)
	if err != nil {
		self.requeue(repoId, request)
	}
	for _, refId := range refIds {
		key := evsRefKey{repoId: repoId, refId: refId}
		if self.readHeldForPin(key, request.fresh) {
			continue
		}
		deferral := &evsPinWaitDeferral{}
		result, err := repo.read(withEvsPinWaitDeferral(ctx, deferral), refId, nil, 0, request.fresh)
		if err != nil {
			if position := deferral.heldPosition(err); 0 < position {
				self.holdReadForPin(ctx, key, position, request.fresh)
				continue
			}
			self.requeue(repoId, &evsSyncRequest{refIds: map[Id]bool{refId: true}, fresh: request.fresh})
			continue
		}
		result.objects.close()
		views := self.viewsOf(repoId, refId)
		self.followEpoch(ctx, repo, refId, result.head, views)

		// A whole-ref change with all its statements held can go out before
		// the next ref's read. Leave prefix lookups to the regular delivery.
		if len(views) != 0 && !slices.ContainsFunc(views, func(view *evsSubscriptionView) bool { return len(view.paths) != 0 }) {
			if ruled, err := repo.prefixRuled(); ruled == nil && err == nil {
				self.raiseOwed(ctx, key, true)
			}
		}
	}
}

// Queues request again after ReadRetryWait.
func (self *evsSubscriber) requeue(repoId Id, request *evsSyncRequest) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dueAt := self.client.clock.Now().Add(self.client.settings.ReadRetryWait)
	if request.all {
		self.queueDiscoveryWithLock(repoId, request.discovery, request.fresh, dueAt)
	}
	for refId := range request.refIds {
		self.queueSyncWithLock(repoId, &refId, request.fresh, dueAt)
	}
}

// The refs a sync reads: the ones asked that a subscription follows, and with all every subscribed ref, a whole repo's
// subscription adding the repo's refs as the day's listing (GET .../refs) gives them, else as this device's pins and
// main do.
func (self *evsSubscriber) refsToRead(ctx context.Context, repo *EvsRepo, request *evsSyncRequest) ([]Id, error) {
	refIdSet := map[Id]bool{}
	everyRef, dailyDue := false, false
	now := self.client.clock.Now()
	day := now.UTC().Format(time.DateOnly)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, state := range self.subscriptions {
			if state.repoId != repo.repoId {
				continue
			}
			if state.refId == nil {
				everyRef = true
				continue
			}
			if request.all || request.refIds[*state.refId] {
				refIdSet[*state.refId] = true
			}
		}
		if everyRef {
			state := self.repoDiscoveries[repo.repoId]
			dailyDue = state.day != day && !now.Before(state.dailyRetryAt) && !now.Before(state.retryAt)
		}
	}()
	var discoveryErr error
	if everyRef {
		maps.Copy(refIdSet, request.refIds)
		if dailyDue {
			request.all, request.fresh, request.discovery = true, true, evsDiscoverAll
		}
		if request.all {
			listed, err := self.listRefs(ctx, repo, request.discovery)
			discoveryErr = err
			for _, refId := range listed {
				refIdSet[refId] = true
			}
		}
	}
	refIds := []Id{}
	for refId := range refIdSet {
		refIds = append(refIds, refId)
	}
	slices.SortFunc(refIds, func(a Id, b Id) int { return strings.Compare(a.String(), b.String()) })
	return refIds, discoveryErr
}

// A whole-repo read always includes pins and main. On a forward hint gap it
// also finds moved refs since the last successful listing. A day boundary,
// unknown cursor, fall or reset requires a full listing.
func (self *evsSubscriber) listRefs(ctx context.Context, repo *EvsRepo, discovery evsRefDiscovery) ([]Id, error) {
	refIdSet := map[Id]bool{}
	mainRefId, err := repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		return nil, err
	}
	refIdSet[mainRefId] = true
	pins, err := self.client.pins.Pins(&repo.repoId)
	if err != nil {
		return nil, err
	}
	for _, pin := range pins {
		refIdSet[pin.RefId] = true
	}
	started := self.client.clock.Now().UTC()
	day := started.Format(time.DateOnly)
	before := func() evsRefDiscoveryState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.repoDiscoveries[repo.repoId]
	}()
	listed := before.day == day
	if self.client.clock.Now().Before(before.retryAt) {
		if discovery != evsDiscoverDaily {
			self.deferRefDiscovery(repo.repoId, discovery, before.retryAt)
		}
	} else if !listed || discovery != evsDiscoverDaily {
		var movedAfter *uint64
		if listed && discovery == evsDiscoverMoved && before.sequence != 0 {
			movedAfter = &before.sequence
		}
		reply, _, err := repo.listRefHeads(ctx, movedAfter)
		if err == nil {
			for _, head := range reply.GetRefs() {
				if refId, err := IdFromBytes(head.GetRefId()); err == nil {
					refIdSet[refId] = true
				}
			}
			self.stateLock.Lock()
			state := self.repoDiscoveries[repo.repoId]
			if state.epoch == before.epoch {
				if movedAfter == nil || reply.GetAll() {
					state.day = day
					state.dailyRetryAt = time.Time{}
				}
				state.sequence = reply.GetPushSequence()
				state.retryAt = time.Time{}
				state.scopeRefusedAt = time.Time{}
				self.repoDiscoveries[repo.repoId] = state
				if _, known := self.repoSequences[repo.repoId]; !known && reply.GetPushSequence() != 0 {
					self.repoSequences[repo.repoId] = reply.GetPushSequence()
				}
			}
			self.stateLock.Unlock()
		} else if discovery != evsDiscoverDaily && ctx.Err() == nil {
			if wait := self.refDiscoveryRetryWait(repo.repoId, err); wait > 0 {
				self.deferRefDiscovery(repo.repoId, discovery, self.client.clock.Now().Add(wait))
			} else if movedAfter == nil {
				// Known refs still advance. A final refusal does not make every
				// subsequent contiguous hint repeat the same unfiltered query.
				self.stateLock.Lock()
				state := self.repoDiscoveries[repo.repoId]
				if state.epoch == before.epoch {
					now := self.client.clock.Now().UTC()
					state.dailyRetryAt = now.Add(self.client.settings.SubscribeResyncInterval)
					nextDay := started.Truncate(24 * time.Hour).Add(24 * time.Hour)
					if nextDay.Before(state.dailyRetryAt) {
						state.dailyRetryAt = nextDay
					}
					self.repoDiscoveries[repo.repoId] = state
				}
				self.stateLock.Unlock()
			}
		}
	}
	refIds := []Id{}
	for refId := range refIdSet {
		refIds = append(refIds, refId)
	}
	slices.SortFunc(refIds, func(a Id, b Id) int { return strings.Compare(a.String(), b.String()) })
	return refIds, nil
}

// Returns the retry delay for a failed listing, or zero to stop retrying this failure.
func (self *evsSubscriber) refDiscoveryRetryWait(repoId Id, err error) time.Duration {
	wait := self.client.settings.ReadRetryWait
	if refusal, refused := EvsErrorOf(err); refused {
		if refusal.RefusesNothing() || refusal.OutcomeUnknown {
			return max(wait, refusal.RetryAfter)
		}
		return 0
	}
	var exchangeError *SidecarApiError
	if errors.Is(err, errEvsNoServiceToken) || (errors.Is(err, ErrEvsUnauthorized) && errors.As(err, &exchangeError)) {
		refusal := sidecarServiceTokenRefusalOf(err)
		if refusal.scopeRefused {
			return self.refDiscoveryScopeWait(repoId)
		}
		if refusal.final {
			return 0
		}
		return max(wait, refusal.retryAfter)
	}
	if errors.Is(err, ErrEvsUnauthorized) || errors.Is(err, ErrEvsReplyInvalid) {
		return 0
	}
	var transportError net.Error
	if errors.As(err, &transportError) || errors.Is(err, io.EOF) || errors.Is(err, ErrEvsReplyCut) ||
		self.client.http.answerLost(err) {
		return wait
	}
	return 0
}

// Scope grants can reach the device before the exchange's gate. Retry until
// the configured window ends, and leave a continuing refusal to the normal
// resync interval so repeated hints cannot restart that window.
func (self *evsSubscriber) refDiscoveryScopeWait(repoId Id) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	settings := self.client.settings
	state := self.repoDiscoveries[repoId]
	now := self.client.clock.Now()
	end := state.scopeRefusedAt.Add(settings.ExchangeScopeWaitTimeout)
	if state.scopeRefusedAt.IsZero() || !now.Before(end.Add(settings.SubscribeResyncInterval)) {
		state.scopeRefusedAt = now
		self.repoDiscoveries[repoId] = state
		end = now.Add(settings.ExchangeScopeWaitTimeout)
	}
	return max(0, min(settings.ReadRetryWait, end.Sub(now)))
}

// A later named hint can wake a read before retryAt. Keep the refs listing's
// service-directed retry time while allowing the named read to proceed.
func (self *evsSubscriber) deferRefDiscovery(repoId Id, discovery evsRefDiscovery, retryAt time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.repoDiscoveries[repoId]
	state.retryAt = retryAt
	self.repoDiscoveries[repoId] = state
	self.queueDiscoveryWithLock(repoId, discovery, true, retryAt)
}

// The ref listing wire call is used by subscription legs including the iOS
// extension. The public streams API wraps it on the legs that expose that API.
// true says that the host takes back what a loss cost it (EvsRefsReseedHeader).
func (self *EvsRepo) listRefHeads(ctx context.Context, movedAfter *uint64) (*protocol.EvsRefsReply, bool, error) {
	path := "/evs/v1/repos/" + evsUrlId(self.repoId) + "/refs"
	if movedAfter != nil {
		path += "?moved_after=" + strconv.FormatUint(*movedAfter, 10)
	}
	reply := &protocol.EvsRefsReply{}
	header, err := self.client.http.callMessageWithHeader(ctx, &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/refs",
		method: http.MethodGet,
		path:   path,
		repoId: self.repoId,
		role:   evsScopeRead,
		retry:  true,
	}, reply)
	if err != nil {
		return nil, false, err
	}
	return reply, header.Get(EvsRefsReseedHeader) == EvsRefsReseedOn, nil
}

// A subscription as one round's read sees it, copied under the lock.
type evsSubscriptionView struct {
	id        Id
	repoId    Id
	refId     *Id
	paths     []string
	pathEpoch uint64
	prefixes  []EvsTokenPath
	callback  EvsRepoChangeFunction
}

// The lease state holds or asks for.
func (self *evsSubscriptionState) view() *evsSubscriptionView {
	return &evsSubscriptionView{id: self.id, repoId: self.repoId, refId: self.refId, pathEpoch: self.pathEpoch, prefixes: self.prefixes}
}

// The subscriptions that follow a ref, copied, in id order.
func (self *evsSubscriber) viewsOf(repoId Id, refId Id) []*evsSubscriptionView {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	views := []*evsSubscriptionView{}
	for _, state := range self.subscriptions {
		if state.repoId == repoId && (state.refId == nil || *state.refId == refId) {
			views = append(views, &evsSubscriptionView{
				id: state.id, repoId: state.repoId, refId: state.refId, paths: state.paths, pathEpoch: state.pathEpoch,
				prefixes: state.prefixes, callback: state.callback,
			})
		}
	}
	slices.SortFunc(views, func(a *evsSubscriptionView, b *evsSubscriptionView) int {
		return strings.Compare(a.id.String(), b.id.String())
	})
	return views
}

// One thing a delivery raises, in version order: a verified statement's change, or a gap's at version.
type evsRaised struct {
	version   uint64
	statement *EvsVerifiedStatement
	gap       bool
}

// The changes owed on one followed ref, raised from its mark to its pin, and the mark moved to where they reach (see
// the file header's marks row). A walk withheld for a statement pinned above this device's config state holds the
// ref, its delivery owed to the release (evs_subscribe_pin_wait.go). While
// other refs still need their reads, only deliver signed changes already held.
func (self *evsSubscriber) raiseOwed(ctx context.Context, key evsRefKey, heldOnly bool) {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	pin, pinned, pinErr := self.client.pins.Pin(key.repoId, key.refId)
	if heldOnly && (pinErr != nil || !pinned) {
		return
	}
	now := self.client.clock.Now()
	var claimed *evsRefMark
	mark := func() *evsRefMark {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.refMarks[key]
		if held == nil || (heldOnly && (!held.owed || now.Before(held.deliverAt) || self.heldForPinWithLock(key))) {
			return nil
		}
		// a raise from here on owes the next delivery
		claimed = held
		held.owed = false
		copied := *held
		copied.versionStatements = maps.Clone(held.versionStatements)
		return &copied
	}()
	switch {
	case mark == nil:
		return
	case pinErr != nil:
		self.oweAgain(key)
		return
	case !pinned:
		// a shred forgot the repo's pins (§11.12): nothing stands to raise, and a later pin starts the ref again
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.refMarks, key)
		}()
		return
	}
	settings := self.client.settings
	// the exchange's invalid_scope is owed again only within ExchangeScopeWaitTimeout of the mark's first
	scopeWaitOpen := mark.scopeRefusedAt.IsZero() || self.client.clock.Now().Before(mark.scopeRefusedAt.Add(settings.ExchangeScopeWaitTimeout))
	deferral := &evsPinWaitDeferral{}
	raised, version, chain, retryErr := self.owedChanges(withEvsPinWaitDeferral(ctx, deferral), key, mark, pin, scopeWaitOpen, heldOnly)
	if heldOnly && (len(raised) == 0 || slices.ContainsFunc(raised, func(change *evsRaised) bool { return change.gap })) {
		self.stateLock.Lock()
		if self.refMarks[key] == claimed {
			claimed.owed = true
		}
		self.stateLock.Unlock()
		return
	}
	heldPosition := deferral.heldPosition(retryErr)
	fell := version < mark.version || (version == mark.version && chain != mark.chain)
	startHold := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.refMarks[key]
		if held == nil {
			// no subscription follows the ref any longer
			return nil
		}
		held.version, held.chain = version, chain
		for heldVersion := range held.versionStatements {
			if fell || heldVersion <= version {
				delete(held.versionStatements, heldVersion)
			}
		}
		if fell || held.gapVersion <= version {
			held.gapVersion = 0
		}
		switch {
		case 0 < heldPosition:
			// owed to the hold, whose release sets when it is due
			held.owed = true
			held.deliverAt = time.Time{}
			return self.holdForPinWithLock(ctx, key, heldPosition, false, false)
		case retryErr != nil:
			now := self.client.clock.Now()
			wait := settings.ReadRetryWait
			if evsScopeRefused(retryErr) {
				if held.scopeRefusedAt.IsZero() {
					held.scopeRefusedAt = now
				}
				// the last try at the window's end, after which the refusal raises a gap
				wait = min(wait, max(0, held.scopeRefusedAt.Add(settings.ExchangeScopeWaitTimeout).Sub(now)))
			}
			held.owed = true
			held.deliverAt = now.Add(wait)
		default:
			// the log went through, or a gap stood for it: a later invalid_scope starts a new window
			held.scopeRefusedAt = time.Time{}
		}
		return nil
	}()
	if startHold != nil {
		startHold()
	}
	if 0 < len(raised) {
		self.raiseChanges(ctx, self.client.Repo(key.repoId), key.refId, raised)
	}
}

// A delivery owed again after ReadRetryWait.
func (self *evsSubscriber) oweAgain(key evsRefKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.refMarks[key]; held != nil {
		held.owed = true
		held.deliverAt = self.client.clock.Now().Add(self.client.settings.ReadRetryWait)
	}
}

// What a delivery from mark to pin raises, in version order, and the version and chain it reaches; the error to retry
// on where the log did not answer, or held what this device cannot judge yet, short of the pin, what was raised before
// standing, nil for none. scopeWaitOpen: the exchange's invalid_scope is one to retry (evsDeliveryRetries).
// With heldOnly, a missing statement leaves the whole delivery for the regular pass.
func (self *evsSubscriber) owedChanges(ctx context.Context, key evsRefKey, mark *evsRefMark, pin *EvsPin, scopeWaitOpen bool, heldOnly bool) ([]*evsRaised, uint64, [sha256.Size]byte, error) {
	pinGap := func() ([]*evsRaised, uint64, [sha256.Size]byte, error) {
		return []*evsRaised{{version: pin.Version, gap: true}}, pin.Version, pin.Chain, nil
	}
	if pin.Version < mark.version || (pin.Version == mark.version && pin.Chain != mark.chain) {
		// a verified reseed lowered the pin (§11.13): what the mark passed above it is history the incident lost
		return pinGap()
	}
	raised := []*evsRaised{}
	version, chain := mark.version, mark.chain
	for version < pin.Version {
		if statement := mark.versionStatements[version+1]; statement != nil {
			pushId, err := IdFromBytes(statement.Statement.Push.GetPushId())
			if err == nil && EvsChainNext(chain, pushId, statement.Statement.Sha256) == statement.Chain {
				raised = append(raised, &evsRaised{version: statement.Version, statement: statement})
				version, chain = statement.Version, statement.Chain
				continue
			}
		}
		if heldOnly {
			return nil, mark.version, mark.chain, nil
		}
		if version < mark.gapVersion && mark.gapVersion <= pin.Version {
			raised = append(raised, &evsRaised{version: mark.gapVersion, gap: true})
			version, chain = mark.gapVersion, mark.gapChain
			continue
		}
		walked, gap, err := self.walkLog(ctx, key, version, chain, pin.Version)
		if err != nil && evsDeliveryRetries(err, scopeWaitOpen) {
			return raised, version, chain, err
		}
		reached := chain
		if 0 < len(walked) {
			reached = walked[len(walked)-1].Chain
		}
		if err != nil || gap || reached != pin.Chain {
			// past the budget, refused for good, or a log that fails its checks or does not reach the pin: which
			// paths changed between is not known
			if err != nil {
				self.client.log.Infof("[evs]a subscribed ref's changes past its mark raise a gap: %v", err)
			}
			raised = append(raised, &evsRaised{version: pin.Version, gap: true})
		} else {
			for _, statement := range walked {
				raised = append(raised, &evsRaised{version: statement.Version, statement: statement})
			}
		}
		version, chain = pin.Version, pin.Chain
	}
	if chain != pin.Chain {
		// held statements that chain from the mark to the pin's version on another history than the pin's, one a
		// verified reseed since took away
		return pinGap()
	}
	return raised, version, chain, nil
}

// The ref's statements after version through throughVersion from GET .../log, verified and chained on from chain as a
// head read's are (EvsVerifier's walk): what a delivery raises where no pin raise carried them. gap where their bytes
// pass §11.9's catch-up budget first, CatchUpByteCount, past which nothing more is read.
func (self *evsSubscriber) walkLog(ctx context.Context, key evsRefKey, version uint64, chain [sha256.Size]byte, throughVersion uint64) ([]*EvsVerifiedStatement, bool, error) {
	return self.walkLogAs(ctx, key, version, chain, throughVersion, false)
}

// walkLog, or where asks, for a caller that only asks whether the ref's history goes on from chain (evsWalkInput.asks).
func (self *evsSubscriber) walkLogAs(ctx context.Context, key evsRefKey, version uint64, chain [sha256.Size]byte, throughVersion uint64, asks bool) ([]*EvsVerifiedStatement, bool, error) {
	remaining := self.client.settings.CatchUpByteCount
	limits := evsLogPageLimits{through: throughVersion, remaining: &remaining}
	blob, gap, err := self.client.spoolLog(ctx, key.repoId, key.refId, version+1, limits, evsLogRange)
	if err != nil || gap {
		return nil, gap, err
	}
	defer self.client.closeLogTranscript(blob)
	cursor := newEvsLogCursor(blob)
	defer cursor.reader.Close()
	input := &evsWalkInput{cursor: cursor, ctx: ctx, retain: evsKeepChanges, asks: asks}
	walked, err := self.client.verifier.walkInput(ctx, key.repoId, key.refId, version, chain, input, throughVersion)
	return walked, false, err
}

// Whether a delivery's log read or walk failed for now, to be tried again, as retryRefusingNothing takes a push's: no
// answer, one that refuses nothing, or the lb's 502 or 504, which is no answer at all (QD-758); a service token that
// may still come, the exchange's 429 or 5xx, a keychain still locked or no api yet, and the exchange's invalid_scope
// while scopeWaitOpen, the mark's first such answer under ExchangeScopeWaitTimeout old; or a statement this device's
// state cannot judge yet. A refusal that settles, evs's own, its 401 twice (ErrEvsUnauthorized) and a service token the
// exchange refused for good or that no enrolled client can have among them, and statements or a log that fail their
// checks, are no retry: the delivery raises a gap, which no wait would have changed.
func evsDeliveryRetries(err error, scopeWaitOpen bool) bool {
	if errors.Is(err, ErrEvsNoConfig) || errors.Is(err, ErrGkmAuthAhead) || errors.Is(err, ErrGkmAuthNotRetained) {
		return true
	}
	if evsError, ok := EvsErrorOf(err); ok {
		return evsError.RefusesNothing() || evsError.OutcomeUnknown
	}
	if errors.Is(err, ErrEvsUnauthorized) {
		return false
	}
	if errors.Is(err, errEvsNoServiceToken) {
		refusal := sidecarServiceTokenRefusalOf(err)
		if refusal.scopeRefused {
			return scopeWaitOpen
		}
		return !refusal.final
	}
	return !errors.Is(err, ErrEvsChainBroken) && !errors.Is(err, ErrEvsStatementRefused) && !errors.Is(err, ErrEvsVersionRule) &&
		!errors.Is(err, ErrEvsFormatUnsupported) && !errors.Is(err, ErrEvsReplyInvalid)
}

// Whether err is the token exchange's invalid_scope to an evs call's service token, and nothing evs answered after it.
func evsScopeRefused(err error) bool {
	return errors.Is(err, errEvsNoServiceToken) && !errors.Is(err, ErrEvsUnauthorized) && sidecarServiceTokenRefusalOf(err).scopeRefused
}

// The changes of raised on refId, in order, against each subscription of the ref: a statement's to each subscription
// whose paths it touched, with none for one this device ignores, and a gap's naming every subscribed path; each
// subscription's own to its callback, and their union to the client's listeners of the repo.
func (self *evsSubscriber) raiseChanges(ctx context.Context, repo *EvsRepo, refId Id, raised []*evsRaised) {
	views := self.viewsOf(repo.repoId, refId)
	if len(views) == 0 {
		return
	}
	// each subscription's prefixes in each epoch a statement is in, derived once a delivery
	epochPrefixes := map[Id]map[uint64][]EvsTokenPath{}
	prefixesIn := func(view *evsSubscriptionView, epoch uint64) []EvsTokenPath {
		if epoch == view.pathEpoch {
			return view.prefixes
		}
		byEpoch := epochPrefixes[view.id]
		if byEpoch == nil {
			byEpoch = map[uint64][]EvsTokenPath{}
			epochPrefixes[view.id] = byEpoch
		}
		prefixes, ok := byEpoch[epoch]
		if !ok {
			var err error
			if prefixes, err = self.tokenizePaths(ctx, repo, view.paths, epoch); err != nil {
				// no key for that epoch: every path counts as touched, never as untouched
				prefixes = nil
			}
			byEpoch[epoch] = prefixes
		}
		return prefixes
	}
	changes := []*EvsRepoChange{}
	viewChanges := map[Id][]*EvsRepoChange{}
	ruled, ruledErr := repo.prefixRuled()
	for _, item := range raised {
		if item.gap {
			change := &EvsRepoChange{RepoId: repo.repoId, RefId: refId, Version: item.version, Gap: true}
			for _, view := range views {
				change.WholeRef = change.WholeRef || len(view.paths) == 0
				change.Paths = append(change.Paths, view.paths...)
				viewChanges[view.id] = append(viewChanges[view.id], &EvsRepoChange{
					RepoId: repo.repoId, RefId: refId, Version: item.version, Gap: true, Paths: evsSortedPaths(view.paths), WholeRef: len(view.paths) == 0,
				})
			}
			change.Paths = evsSortedPaths(change.Paths)
			changes = append(changes, change)
			continue
		}
		verified := item.statement
		push := verified.Statement.Push
		touched := evsStatementTokenPaths(verified.Statement)
		if ruled != nil {
			// no change event for a change this device ignores (DESIGN-DETAILS 16.2.5): its subscribers hear of
			// the alarm, not of a change
			followed, any := ruled.followed(ctx, repo, refId, verified)
			if !any {
				continue
			}
			touched = followed
		} else if ruledErr != nil {
			// a ruled repo this client cannot judge: its reads refuse, and a change event would only prompt one
			continue
		}
		change := &EvsRepoChange{
			RepoId:    repo.repoId,
			RefId:     refId,
			Version:   verified.Version,
			PathEpoch: push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0,
		}
		change.PushId, _ = IdFromBytes(push.GetPushId())
		change.SignerSidecarId, _ = IdFromBytes(push.GetSignerSidecarId())
		change.SignedAt = time.UnixMilli(push.GetTimeMs())
		matched := false
		for _, view := range views {
			own := &EvsRepoChange{RepoId: change.RepoId, RefId: refId, Version: change.Version, PushId: change.PushId,
				SignerSidecarId: change.SignerSidecarId, SignedAt: change.SignedAt, PathEpoch: change.PathEpoch}
			if len(view.paths) == 0 {
				own.WholeRef = true
			} else {
				prefixes := prefixesIn(view, max(1, push.GetPathEpoch()))
				for i, path := range view.paths {
					if prefixes == nil || len(prefixes[i]) == 0 || evsTokenPathsTouch(prefixes[i], touched) {
						own.Paths = append(own.Paths, path)
					}
				}
			}
			if !own.WholeRef && len(own.Paths) == 0 {
				continue
			}
			matched = true
			change.WholeRef = change.WholeRef || own.WholeRef
			change.Paths = append(change.Paths, own.Paths...)
			own.Paths = evsSortedPaths(own.Paths)
			viewChanges[view.id] = append(viewChanges[view.id], own)
		}
		if matched {
			change.Paths = evsSortedPaths(change.Paths)
			changes = append(changes, change)
		}
	}
	self.deliver(repo.repoId, views, changes, viewChanges)
}

// Every token path a statement names: its changes, or with its list not inline, its covering prefixes.
func evsStatementTokenPaths(statement *EvsStatement) []EvsTokenPath {
	tokenPaths := []EvsTokenPath{}
	for _, change := range statement.Changes {
		tokenPaths = append(tokenPaths, change.TokenPath)
	}
	return append(tokenPaths, statement.ChangedPrefixes...)
}

// Whether prefix and any of tokenPaths are on one branch of the tree: one a prefix of the other (§11.10's match row).
func evsTokenPathsTouch(prefix EvsTokenPath, tokenPaths []EvsTokenPath) bool {
	for _, tokenPath := range tokenPaths {
		if tokenPath.HasPrefix(prefix) || prefix.HasPrefix(tokenPath) {
			return true
		}
	}
	return false
}

// Paths deduplicated and sorted.
func evsSortedPaths(paths []string) []string {
	sorted := slices.Clone(paths)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

// Calls each subscription's callback with its own changes and each listener of the repo with the union, in order.
func (self *evsSubscriber) deliver(repoId Id, views []*evsSubscriptionView, changes []*EvsRepoChange, viewChanges map[Id][]*EvsRepoChange) {
	listeners := func() []EvsRepoChangeFunction {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listenerIds := []int{}
		for listenerId := range self.listeners {
			listenerIds = append(listenerIds, listenerId)
		}
		slices.Sort(listenerIds)
		listeners := []EvsRepoChangeFunction{}
		for _, listenerId := range listenerIds {
			listener := self.listeners[listenerId]
			if listener.repoId == nil || *listener.repoId == repoId {
				listeners = append(listeners, listener.listener)
			}
		}
		return listeners
	}()
	for _, view := range views {
		if view.callback == nil {
			continue
		}
		for _, change := range viewChanges[view.id] {
			view.callback(change)
		}
	}
	for _, change := range changes {
		for _, listener := range listeners {
			listener(change)
		}
	}
}

// §11.6's leases row on the client: a subscription whose lease is in an epoch below the ref's current one (main's for
// a whole repo's subscription) is re-tokenized in the current epoch and owed a lease, its old prefixes kept to delete
// once the new lease lands.
func (self *evsSubscriber) followEpoch(ctx context.Context, repo *EvsRepo, refId Id, head *EvsVerifiedHead, views []*evsSubscriptionView) {
	if len(views) == 0 {
		return
	}
	current := max(1, head.Head.GetPathEpoch().GetCurrent())
	mainRefId, err := repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		return
	}
	moved := false
	for _, view := range views {
		if (view.refId == nil && refId != mainRefId) || current <= view.pathEpoch {
			continue
		}
		prefixes, err := self.tokenizePaths(ctx, repo, view.paths, current)
		if err != nil {
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			state := self.subscriptions[view.id]
			if state == nil || current <= state.pathEpoch {
				return
			}
			if !state.leasedAt.IsZero() || state.unanswered {
				state.retireLease(state.pathEpoch, state.prefixes)
			}
			state.unanswered = false
			state.pathEpoch = current
			state.prefixes = prefixes
			state.leasedAt = time.Time{}
			state.leaseDueAt = time.Time{}
			state.renewAt = time.Time{}
			moved = true
		}()
	}
	if moved {
		self.persist(repo.repoId)
		self.wakeRounds()
	}
}
