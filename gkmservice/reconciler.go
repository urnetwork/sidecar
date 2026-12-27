// §10.6's reconciler (R-KEYS-14; D-KEYS-5, D-KEYS-19, D-KEYS-20, D-KEYS-21; FI-6), which taskworker runs (§19.4;
// KEYS-M2-17 wires it into taskworker): gkm's server-side duties that no request drives.
//
//   - pending hints: when a network's verified state shrinks or grows a repo's key holders, pending goes on the
//     per-client gkm topic to the repo's writers, the entry's signer first, as the revoking device commits the Remove
//     first (§10.6's pending changes, KF4); in the directory group only to that signer and the config writers (§10.9).
//     While a repo's write gate is closed the hint repeats every PendingHintInterval (60 s). An expiry closes a gate
//     with no log entry, so the reconciler keeps each network's next holder expiry and wakes for it. It repeats
//     too, every DroppedLeafHintInterval, while the state shows a holder dropped since the newest epoch's auth pin
//     and time, whatever the gate says (DESIGN-DETAILS 6.2.3's H1): a wrapped writer's rotation reopens the gate
//     while the dropped holder's leaf may still stand, and a leaf that may commit no Remove waits on a writer leaf
//     to commit it. gkm cannot see whether the dropped holder was a leaf, so the hint goes either way, and it
//     stops at the first epoch whose pin passes the drop. A repo a sidecar with no leaf created, a tagged or
//     ephemeral one, has no group until a member device forms it (QD-638): while such a repo stands keying with no
//     form, pending goes to the network's config writers every PendingHintInterval, naming no group, since none
//     exists, and the first member device that may form it runs KF1's steps 2 to 4 (sidecar's FormAgentRepos); for
//     an agents' enclave's agent repo it goes to its sponsor's devices, its admins, while that incarnation's
//     admission stands (DESIGN-COMPUTE §16.6). A repo is watched for this from the state that first holds it until it
//     has a form, is active, or is gone, or the enclave that created it ended, so one placed after its RepoCreate is
//     still found. A repo whose gate the store did not read is read again at its interval too, and a change of holders
//     that read was for is hinted once it answers, the signer of each entry beside the writers. Work is driven by
//     the state's changes ({acl_<networkId>}v, through GkmReconcilerState.Watch) and those expiry times, never by a
//     scan of every repo each minute; what a change costs is its own network's repos, and a gate's check reads its
//     repo's newest form and generation.
//   - sweeps (retention.go): epoch retention by acks, staged-wrap GC and §2.8's TTLs, a page of groups, sidecars and
//     members a run, from a cursor the task framework keeps between runs. A preservation hold pauses them.
//   - ShredGroup (shred.go): §11.12's shred of a repo's gkm objects, which no hold pauses.
//   - a forwarding Delegation's reader key object, dkey/<network_id>/<delegation_id> (delegation_keys.go; QD-763),
//     goes DelegationKeyRetention (24 h) after its Delegation ended or was superseded, which the state's rows show at
//     a position: from the time the host gives that position (GkmNetworkState.PositionTime), else from when this
//     process first saw the end. An end this process saw stays tracked after its row leaves the rows, which it does
//     once retention passes it by 4,096 positions (QD-648) and a busy network reaches within the day, so its object
//     still goes on schedule (QD-675). The network's pass finds each one due and sets its wake for the next; a deleter
//     of its own deletes them one at a time, each as §11.13's unfunded P2 at rank retention, re-checking first whether
//     a hold covers the network, which keeps the object for a later try.
//   - QD-675's sweep, on the prefix the key's network gives (QD-763): an end whose row left the rows before this
//     process first read its network, across a restart or for a network read late, is in no table. So the pass lists
//     gkm/dkey/<network_id>/ of each network whose state the reconciler holds, at the network's first pass in this
//     process and every DelegationKeySweepInterval after, and hands the deleter at once each object that no
//     forwarding row in the state's rows and no tracked end names: its row has left, so its retention has passed and
//     nothing a rotator seals still needs it. A network whose state it does not hold is never listed, and gkm/dkey/
//     never whole, so such a network's objects stand until the reconciler reads it, which a start's listing (the
//     networks row below) brings about for every gkm network: every doubt keeps data. An object written at or after
//     the time of the state's newest entry, less DelegationKeySweepClockSkew, stays too, since its sidecar uploads it
//     once gkm's own state holds its row, which this state may not have reached; so does every object when that time
//     is unknown. One pass lists at most DelegationKeySweepNetworkCount networks, the longest due first, and the next
//     pass comes at once while more are due, so a resync's many first sights do not list in one pass.
//   - §10.6's networks row (owner decision 371; QD-893): the gate cache holds a network from the first {acl_}v event
//     it hears on, so after a restart a network whose log is quiet would get no hint, expiry wake, key deletion or
//     sweep until its log moved. A host that lists the networks with a config log and a gkm-gated service
//     (GkmReconcilerDeps.Networks: taskworker's network_acl_head under sidecar.yml's gkm gate) has the reconciler
//     take them a page of NetworkPageCount at once and the next page NetworkPageInterval later, which spreads the
//     cold loads they cost (§8.18's fan-out risk). Each listed network the reconciler holds nothing of is asked of
//     the state (GkmReconcilerStateLoader.Load, which tells the gate cache, whose loads run under its
//     LoadConcurrency) and given a wake PendingHintInterval on, should its load fail; its install's change reads it
//     as a first sight. A read at a wake that finds no state, a network the bounded cache evicted among them, asks
//     for it again and owes the network that wake, which its next read with a state takes: an expiry passed while
//     it was out still has its gate checked. A read a change woke that finds the network evicted already asks at its
//     retry wake instead, so networks a cache too small for them loads in turn do not load each other out in a ring.
//     A network whose state keeps failing is read again PendingHintInterval on, doubling to StateRetryMaxInterval.
//
// The hint loop runs on the reconciler's own goroutine, started by its constructor, and the key objects' deleter on
// another; hints go out through ServiceHost.Push.HintSidecars, lossy, a lost one covered by the next interval or the
// clients' hourly resync (§6.8).
//
// Safe for concurrent use. No lock is held across I/O.

package gkmservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One network's newest verified state as the reconciler reads it.
type GkmNetworkState struct {
	View sidecar.GkmAuthView
	// Every repo the state holds, sorted.
	RepoIds []sidecar.Id
	// The time of the log's entry at a position the state judges, false where the host cannot tell: when a forwarding
	// Delegation ended or was superseded, from which its key object's DelegationKeyRetention runs. Nil tells none, and
	// the reconciler counts from when it first saw the end.
	PositionTime func(n uint64) (time.Time, bool)
}

// One move of a network's state, as {acl_<networkId>}v announces it.
type GkmStateChange struct {
	NetworkId sidecar.Id
	// The newest entry's signer, a revocation's revoking device, whose pending hint goes first; nil when not known.
	SignerId *sidecar.Id
	// the signers of the changes a pass takes with this one, noted before it
	earlierSignerIds []sidecar.Id
}

// The signers of a change's entries, each once, in the order they were noted.
func (self *GkmStateChange) signerIds() []sidecar.Id {
	if self.SignerId == nil {
		return self.earlierSignerIds
	}
	return gkmSignersOnce(self.earlierSignerIds, []sidecar.Id{*self.SignerId})
}

// The signers of two lists, each once, a's first.
func gkmSignersOnce(a []sidecar.Id, b []sidecar.Id) []sidecar.Id {
	signerIds := make([]sidecar.Id, 0, len(a)+len(b))
	for _, signerId := range slices.Concat(a, b) {
		if !slices.Contains(signerIds, signerId) {
			signerIds = append(signerIds, signerId)
		}
	}
	return signerIds
}

// What the reconciler reads of the authorization log and of sidecars' standing: §8.9's gate cache over
// {acl_<networkId>}e and proj/, AclGkmReconcilerState (reconciler_state_acl.go; QD-718), which taskworker supplies
// (KEYS-M2-17), and a fake in T2. Safe for concurrent use.
type GkmReconcilerState interface {
	// Calls changed for each move of a network's state, and with nil after a lost subscription, so every network is
	// read again. changed never blocks. Returns the call that stops it.
	Watch(changed func(change *GkmStateChange)) (stop func(), err error)
	// The networks whose state the host holds: what a resync reads.
	Networks() []sidecar.Id
	// A network's newest verified state. An error skips the network until its next change or wake.
	State(ctx context.Context, networkId sidecar.Id) (*GkmNetworkState, error)
	// The network that admits a sidecar and whether its newest state revoked it; known false for a sidecar no loaded
	// state admits, whose objects the sweeps then keep.
	SidecarStanding(ctx context.Context, sidecarId sidecar.Id) (networkId sidecar.Id, revoked bool, known bool, err error)
}

// A GkmReconcilerState that loads a network's state when asked: AclGkmReconcilerState, which tells its gate cache. The
// reconciler asks for each network a start lists that it holds nothing of, and for one a read at a wake finds not
// loaded (the file header's networks row). A state that is no loader is asked nothing, and holds what it holds.
type GkmReconcilerStateLoader interface {
	// Starts loading the network's state and returns at once, never blocking; Watch tells its install as any other
	// change.
	Load(networkId sidecar.Id)
}

// One page of the networks a start has the reconciler read (§10.6's networks row): of at most limit networks with a
// config log after afterNetworkId, nil from the first, in id order, those a gkm-gated service is enabled for; and
// next, past the last network the page looked at, where the following page starts, nil once none is left. An error
// leaves the cursor where it was.
type GkmNetworkPages func(ctx context.Context, afterNetworkId *sidecar.Id, limit int) (networkIds []sidecar.Id, next *sidecar.Id, err error)

// How far a start's listing has come: what a test waits on.
type GkmNetworkListing struct {
	// Pages read, a failed one among them.
	PageCount int
	// Pages that failed, each read again from the same cursor at the next interval.
	FailureCount int
	// No network is left past the last page, or nothing is listed.
	Done bool
}

// What tunes the reconciler (connect/CODESTYLE.md's settings rule).
type GkmReconcilerSettings struct {
	// The engine's bounds the reconciler reads objects under: list pages, object sizes, the forms' bound and place/'s
	// resolution.
	Service *GkmServiceSettings

	// §10.6's retention (Q-KEYS-11): an epoch goes once it is this old and every ack written within this has passed
	// it, never the newest, and only while the ack family has existed this long, so a lost family delays deletions
	// and never causes one: 30 days.
	EpochRetention time.Duration
	// Staged objects whose c8 is not gen/<g>'s, recovery wraps included, go once this old: 24 h.
	StagedGcAge time.Duration
	// A recipient's delivery of g to an older key goes this long after one to a newer key exists: 30 days.
	OlderKeyDeliveryAge time.Duration
	// gkm-4: KeyPackages until claimed or this old, claims this long: 90 days.
	KeyPackageLifetime time.Duration
	// gkm-5: a Welcome and its pointers at most this long, a pointer earlier once its recipient acked past its
	// epoch: 90 days.
	WelcomeLifetime time.Duration
	// gkm-4: a ReaderKey goes this long after its not_after, and a removed sidecar's at its not_after: 400 days. No key is
	// sealed to a lapsed one, but its age is how long its device has not run, by which a member's closed browsers leave the
	// list (§7.10's stale row; sidecar's gkm_worker_use.go). It is past every stale_leaf_days a year and a month long.
	ReaderKeyRetention time.Duration
	// pending repeats this often while a gate is closed (§10.6's pending changes: 60 s).
	PendingHintInterval time.Duration
	// pending repeats this often while a holder dropped since the newest epoch's pin and time, the gate open or
	// not (DESIGN-DETAILS 6.2.3's H1): 60 s, one wake a minute per affected group.
	DroppedLeafHintInterval time.Duration
	// How far ahead a network's next holder expiry is looked for; one past it is found at the wake that horizon
	// sets.
	ExpiryHorizon time.Duration
	// Units, each a group, a sidecar's family or a member's recovery wraps, one sweep run takes.
	SweepUnitCount int
	// How long a finished sweep pass waits before the next one starts.
	SweepInterval time.Duration
	// How long one sweep run may take.
	SweepRunTime time.Duration
	// The most networks whose last state the reconciler keeps; past it one is forgotten, and its next change is
	// judged as a first sight.
	NetworkCount int
	// The most closed gates the reconciler re-hints; past it a new one waits for its network's next change.
	ClosedGateCount int
	// How long one hint send may take.
	HintTimeout time.Duration
	// The most keys one group's, sidecar's or member's family may hold before a sweep of it alarms.
	UnitKeyMaxCount int
	// The unfunded P2 backlog, in priced bytes, a sweep page declares on each metadata cluster while it runs, so the
	// governor shares the unfunded allowance with this process (§11.13's accounts row): an estimate, since a page
	// cannot know what it deletes before it lists. 4 MiB, a page of 256 units deleting about four objects each at
	// §11.13's ~3.5 KiB a delete.
	SweepBacklogByteCount int64
	// A forwarding Delegation's reader key object goes this long after its Delegation ended or was superseded
	// (DESIGN-DETAILS 4.8's §10.6 row): 24 h, so a rotation in flight at the end still finds what it seals to.
	DelegationKeyRetention time.Duration
	// How long a key object's deletion that a hold kept, or that failed, waits before it is tried again: one hour, a
	// sweep's interval.
	DelegationKeyRetryInterval time.Duration
	// The most forwarding Delegations whose end this process keeps track of for their key objects, across every
	// network, whether their rows still stand or not; past it, done ones are forgotten first, and a new one waits for
	// a later pass.
	DelegationKeyTrackCount int
	// How many key objects due for deletion wait for the deleter at once; one past it is queued at a later pass.
	DelegationKeyDeleteQueueCount int
	// How long after a network's last sweep of its key objects the next is due (QD-675, QD-763): its first comes at
	// its first pass in this process, which after a restart finds every object whose row left while no process
	// tracked its end, and one an hour after, a sweep's interval, finds what a full table or a coalesced read let go
	// by. Each costs one LIST of the network's prefix.
	DelegationKeySweepInterval time.Duration
	// The most networks one pass sweeps: 64. The rest wait for the next pass, which comes at once, so the many first
	// sights of a resync do not stall the hint loop on their LISTs.
	DelegationKeySweepNetworkCount int
	// How far the store's clock may run ahead of the log's entry times: a key object written after the time of the
	// state's newest entry, less this, may answer a row the state has not reached, and the sweep keeps it. 5 min,
	// well past what NTP keeps servers' clocks within.
	DelegationKeySweepClockSkew time.Duration

	// The networks one page of a start's listing reads (§10.6's networks row; owner decision 371): 100. Each the
	// reconciler holds nothing of costs the gate cache one cold load, which runs under the cache's LoadConcurrency,
	// and the reconciler a first sight of each of its repos once it installs.
	NetworkPageCount int
	// How long after one page of the listing the next is read: 10 s, so a start's cold loads come at most
	// NetworkPageCount a NetworkPageInterval, some 17 minutes for 10,000 networks (§8.18's fan-out risk).
	NetworkPageInterval time.Duration
	// The longest a network whose state keeps failing to load waits before it is read and asked for again: the wait
	// starts at PendingHintInterval and doubles at each read in a row that finds no state, up to this. 1 h, a sweep's
	// interval, so a store that fails for long costs a load a network an hour, while a network the gate cache evicted
	// waits PendingHintInterval at most, its load at the first ask installing within it.
	StateRetryMaxInterval time.Duration
}

// The production defaults.
func DefaultGkmReconcilerSettings() *GkmReconcilerSettings {
	return &GkmReconcilerSettings{
		Service:             DefaultGkmServiceSettings(),
		EpochRetention:      30 * 24 * time.Hour,
		StagedGcAge:         24 * time.Hour,
		OlderKeyDeliveryAge: 30 * 24 * time.Hour,
		KeyPackageLifetime:  90 * 24 * time.Hour,
		WelcomeLifetime:     90 * 24 * time.Hour,
		ReaderKeyRetention:  400 * 24 * time.Hour,
		PendingHintInterval: 60 * time.Second,
		ExpiryHorizon:       24 * time.Hour,

		DroppedLeafHintInterval: 60 * time.Second,

		SweepUnitCount:  256,
		SweepInterval:   1 * time.Hour,
		SweepRunTime:    10 * time.Minute,
		NetworkCount:    100 * 1000,
		ClosedGateCount: 100 * 1000,
		HintTimeout:     5 * time.Second,
		UnitKeyMaxCount: 256 * 1024,

		SweepBacklogByteCount: 4 * 1024 * 1024,

		DelegationKeyRetention:        24 * time.Hour,
		DelegationKeyRetryInterval:    1 * time.Hour,
		DelegationKeyTrackCount:       100 * 1000,
		DelegationKeyDeleteQueueCount: 1024,

		DelegationKeySweepInterval:     1 * time.Hour,
		DelegationKeySweepNetworkCount: 64,
		DelegationKeySweepClockSkew:    5 * time.Minute,

		NetworkPageCount:      100,
		NetworkPageInterval:   10 * time.Second,
		StateRetryMaxInterval: 1 * time.Hour,
	}
}

// Refuses a value the design's argument cannot take.
func (self *GkmReconcilerSettings) Validate() error {
	if self.Service == nil {
		return fmt.Errorf("%w: no service settings", ErrGkmSettings)
	}
	if err := self.Service.Validate(); err != nil {
		return err
	}
	for _, value := range []struct {
		name  string
		value int64
	}{
		{name: "EpochRetention", value: int64(self.EpochRetention)},
		{name: "StagedGcAge", value: int64(self.StagedGcAge)},
		{name: "OlderKeyDeliveryAge", value: int64(self.OlderKeyDeliveryAge)},
		{name: "KeyPackageLifetime", value: int64(self.KeyPackageLifetime)},
		{name: "WelcomeLifetime", value: int64(self.WelcomeLifetime)},
		{name: "ReaderKeyRetention", value: int64(self.ReaderKeyRetention)},
		{name: "PendingHintInterval", value: int64(self.PendingHintInterval)},
		{name: "DroppedLeafHintInterval", value: int64(self.DroppedLeafHintInterval)},
		{name: "ExpiryHorizon", value: int64(self.ExpiryHorizon)},
		{name: "SweepUnitCount", value: int64(self.SweepUnitCount)},
		{name: "SweepInterval", value: int64(self.SweepInterval)},
		{name: "HintTimeout", value: int64(self.HintTimeout)},
		{name: "UnitKeyMaxCount", value: int64(self.UnitKeyMaxCount)},
		{name: "SweepBacklogByteCount", value: self.SweepBacklogByteCount},
		{name: "DelegationKeyRetention", value: int64(self.DelegationKeyRetention)},
		{name: "DelegationKeyRetryInterval", value: int64(self.DelegationKeyRetryInterval)},
		{name: "DelegationKeyTrackCount", value: int64(self.DelegationKeyTrackCount)},
		{name: "DelegationKeyDeleteQueueCount", value: int64(self.DelegationKeyDeleteQueueCount)},
		{name: "DelegationKeySweepInterval", value: int64(self.DelegationKeySweepInterval)},
		{name: "DelegationKeySweepNetworkCount", value: int64(self.DelegationKeySweepNetworkCount)},
		{name: "NetworkPageCount", value: int64(self.NetworkPageCount)},
		{name: "NetworkPageInterval", value: int64(self.NetworkPageInterval)},
		{name: "StateRetryMaxInterval", value: int64(self.StateRetryMaxInterval)},
	} {
		if value.value <= 0 {
			return fmt.Errorf("%w: %s must be positive", ErrGkmSettings, value.name)
		}
	}
	if self.DelegationKeySweepClockSkew < 0 {
		// a negative margin would judge an object written after the state's newest entry
		return fmt.Errorf("%w: DelegationKeySweepClockSkew must not be negative", ErrGkmSettings)
	}
	return nil
}

// What the reconciler takes beyond its host and settings.
type GkmReconcilerDeps struct {
	// The authorization state. Required: without it no hint goes and no sidecar's objects are swept.
	State GkmReconcilerState
	// The holds every sweep reads. nil reads hold/ through a HoldSet of the reconciler's own.
	Holds *sidecar.HoldSet
	// Alarms and lifecycle. nil discards.
	Log sidecar.Logger
	// The networks a start reads (§10.6's networks row): every one with a config log and a gkm-gated service, which
	// taskworker lists from network_acl_head under sidecar.yml's gkm gate. nil lists none, and each network is read
	// from its first change on.
	Networks GkmNetworkPages
}

// One network as the reconciler last read it.
type gkmReconcilerNetwork struct {
	state *GkmNetworkState
	// When to read it again for an expiry, zero for none within the horizon.
	nextWake time.Time
	// When this process last swept its key objects' prefix, zero for never: its next sweep is due
	// DelegationKeySweepInterval after.
	delegationKeySweptAt time.Time
	// Reads in a row that found no state, which set how long the next waits (StateRetryMaxInterval).
	stateFailureCount int
	// A wake's read found no state, so the next read that finds one checks every repo's gate as that wake would have.
	wakeOwed bool
}

// A forwarding Delegation that ended or was superseded, whose reader key object goes DelegationKeyRetention after,
// whether its row still stands in its network's rows or has left them (QD-675).
type gkmDelegationKeyEnd struct {
	// when it ended or was superseded, or when this process first saw that where the host cannot tell
	endedAt time.Time
	// with the deleter now
	queued bool
	// its object is gone
	done bool
	// a kept or failed deletion's next try
	retryAt time.Time
}

// One key object due for deletion, as the deleter's queue holds it.
type gkmDelegationKeyDelete struct {
	networkId    sidecar.Id
	delegationId string
	// a sweep found no row and no tracked end naming it (QD-675): no end of it is kept, and a kept or failed deletion
	// waits for the network's next sweep
	swept bool
}

// A repo whose gate was closed at its last check, re-hinted each interval.
type gkmClosedGate struct {
	networkId sidecar.Id
	// when its last pending hint went
	hintedAt time.Time
	// how often its hint repeats: the gate's interval while it is closed, the dropped leaf's while only that holds
	interval time.Duration
	// a repo with no form yet, watched for a sidecar with no leaf having created it (QD-638), whose hint goes to the
	// config writers and names no group
	formless bool
	// a repo whose gate the store did not read, which no hint has gone about since
	unread bool
	// changes of holders no hint has told of yet, and the signers of their entries, each once, as far as known
	owed          bool
	owedSignerIds []sidecar.Id
}

// The reconciler. See the file header.
type GkmReconciler struct {
	ctx      context.Context
	cancel   context.CancelFunc
	host     *sidecar.ServiceHost
	settings *GkmReconcilerSettings
	state    GkmReconcilerState
	// state, when it loads what it is asked for; nil asks nothing
	loader GkmReconcilerStateLoader
	clock  sidecar.Clock
	log    sidecar.Logger
	blobs  sidecar.BlobStore
	places *sidecar.EvsRepoPlaceResolver
	holds  *sidecar.HoldSet

	stateLock      sync.Mutex
	networkEntries map[sidecar.Id]*gkmReconcilerNetwork
	pendingChanges map[sidecar.Id]*GkmStateChange
	resyncPending  bool
	closedGates    map[sidecar.Id]*gkmClosedGate
	// each forwarding Delegation whose end this process saw, by network and delegation_id, kept until its object is
	// gone and its row has left the rows
	delegationKeyEnds map[sidecar.Id]map[string]*gkmDelegationKeyEnd
	// how many ends delegationKeyEnds holds in all
	delegationKeyEndCount int
	// the key objects a sweep handed the deleter that it has not finished, by network and delegation_id, which a
	// later sweep does not hand it again
	delegationKeySweeps map[sidecar.Id]map[string]bool

	// the key objects due for deletion, which the deleter takes one at a time
	delegationKeyDeletes chan *gkmDelegationKeyDelete
	// deletions the deleter finished, done or not: what a test waits on
	delegationKeyDeleteCount *sidecar.MonitorValue[int]

	wake      chan struct{}
	passCount *sidecar.MonitorValue[int]
	// whether the loop waits, its timer set: a test moves a fake clock only then, so the move reaches the timer
	idle      *sidecar.MonitorValue[bool]
	stopWatch func()
	// how far the start's listing has come
	listing *sidecar.MonitorValue[GkmNetworkListing]
}

// Starts the reconciler's hint loop on host, which needs Blobs and Budget, since every sweep's delete spends §11.13's
// P2 (budget.go), and the start's listing of deps.Networks; its sweeps run once RegisterSweep has registered them. It
// runs until ctx ends or Close.
func NewGkmReconciler(ctx context.Context, host *sidecar.ServiceHost, settings *GkmReconcilerSettings, deps *GkmReconcilerDeps) (*GkmReconciler, error) {
	if host == nil || host.Blobs == nil {
		return nil, errors.New("gkm's reconciler needs a host with Blobs")
	}
	if host.Budget == nil {
		return nil, errors.New("gkm's reconciler needs a write budget: no metadata write may go unpriced (§11.13)")
	}
	if settings == nil {
		settings = DefaultGkmReconcilerSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if deps == nil || deps.State == nil {
		return nil, errors.New("gkm's reconciler needs the authorization state")
	}
	log := deps.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	clock := host.ClockOrReal()
	holds := deps.Holds
	if holds == nil {
		holds = sidecar.NewHoldSet(host.Blobs, clock, nil)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	loader, _ := deps.State.(GkmReconcilerStateLoader)
	self := &GkmReconciler{
		ctx:            cancelCtx,
		cancel:         cancel,
		host:           host,
		settings:       settings,
		state:          deps.State,
		loader:         loader,
		clock:          clock,
		log:            log,
		blobs:          host.Blobs,
		places:         sidecar.NewEvsRepoPlaceResolver(host.Blobs, clock, settings.Service.Place),
		holds:          holds,
		networkEntries: map[sidecar.Id]*gkmReconcilerNetwork{},
		pendingChanges: map[sidecar.Id]*GkmStateChange{},
		closedGates:    map[sidecar.Id]*gkmClosedGate{},
		wake:           make(chan struct{}, 1),
		passCount:      sidecar.NewMonitorValue(0),
		idle:           sidecar.NewMonitorValue(false),
		listing:        sidecar.NewMonitorValue(GkmNetworkListing{Done: deps.Networks == nil}),

		delegationKeyEnds:        map[sidecar.Id]map[string]*gkmDelegationKeyEnd{},
		delegationKeySweeps:      map[sidecar.Id]map[string]bool{},
		delegationKeyDeletes:     make(chan *gkmDelegationKeyDelete, settings.DelegationKeyDeleteQueueCount),
		delegationKeyDeleteCount: sidecar.NewMonitorValue(0),
	}
	stopWatch, err := deps.State.Watch(self.noteChange)
	if err != nil {
		cancel()
		return nil, err
	}
	self.stopWatch = stopWatch
	go self.run()
	go self.runDelegationKeyDeletes()
	if deps.Networks != nil {
		go self.listNetworks(deps.Networks)
	}
	return self, nil
}

// Ends the hint loop and the watch. Safe more than once.
func (self *GkmReconciler) Close() {
	self.cancel()
}

// Passes of the hint loop finished, and a channel that closes at the next: what a test waits on.
func (self *GkmReconciler) Passes() (count int, changed chan struct{}) {
	return self.passCount.Get()
}

// Whether the hint loop waits with its timer set, and a channel that closes when that changes: what a test waits on
// before it moves a fake clock. The loop sets its timer from the clock's time when the pass ends, so a move made while
// a pass runs may set that timer up to the move's length late; a test that moves the clock only while the loop waits,
// by at most the gate's hint interval, then waits for the pass the move starts, reaches every wake.
func (self *GkmReconciler) Idle() (idle bool, changed chan struct{}) {
	return self.idle.Get()
}

// How far the start's listing has come, and a channel that closes when it moves: what a test waits on. A page is
// counted once the wait for the next is set, so a fake clock moved after the count reaches that wait.
func (self *GkmReconciler) NetworkListing() (listing GkmNetworkListing, changed chan struct{}) {
	return self.listing.Get()
}

// The start's listing (the file header's networks row): pages from the first, NetworkPageCount networks a page, one at
// once and the next NetworkPageInterval after, until a page leaves none or the reconciler ends. A page that fails is
// read again from the same cursor at the next interval.
func (self *GkmReconciler) listNetworks(pages GkmNetworkPages) {
	var afterNetworkId *sidecar.Id
	for {
		networkIds, next, err := pages(self.ctx, afterNetworkId, self.settings.NetworkPageCount)
		if err != nil {
			if self.ctx.Err() != nil {
				return
			}
			self.log.Warningf("[gkm reconciler] a page of the networks to read did not list, read again in %s: %v", self.settings.NetworkPageInterval, err)
		} else {
			now := self.clock.Now()
			listedCount := 0
			for _, networkId := range networkIds {
				if self.listNetwork(networkId, now) {
					listedCount += 1
				}
			}
			if 0 < listedCount {
				// the loop's next wait counts the listed networks' wakes
				select {
				case self.wake <- struct{}{}:
				default:
				}
			}
			afterNetworkId = next
		}
		done := err == nil && afterNetworkId == nil
		var timeout <-chan time.Time
		if !done {
			// set before the page is counted, so a test that moves the clock once it sees the count reaches it
			timeout = self.clock.After(self.settings.NetworkPageInterval)
		}
		self.listing.Update(func(listing GkmNetworkListing) GkmNetworkListing {
			listing.PageCount += 1
			if err != nil {
				listing.FailureCount += 1
			}
			listing.Done = done
			return listing
		})
		if done {
			return
		}
		select {
		case <-self.ctx.Done():
			return
		case <-timeout:
		}
	}
}

// One network the listing gives, unless the reconciler holds it already, read or waiting for a retry: asked of the
// state, and woken PendingHintInterval on should its load fail, its install's change reading it before that. true
// when it was listed.
func (self *GkmReconciler) listNetwork(networkId sidecar.Id, now time.Time) bool {
	listed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.networkEntries[networkId]; ok {
			return false
		}
		// the entry first, so the install's change finds it
		self.networkEntryWithLock(networkId).nextWake = now.Add(self.settings.PendingHintInterval)
		return true
	}()
	if listed && self.loader != nil {
		self.loader.Load(networkId)
	}
	return listed
}

// Notes a change and wakes the loop, never blocking: the state's watch calls it.
func (self *GkmReconciler) noteChange(change *GkmStateChange) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if change == nil {
			self.resyncPending = true
			return
		}
		if held, ok := self.pendingChanges[change.NetworkId]; ok {
			// one pass reads both, so it hints the signer of each
			change = &GkmStateChange{NetworkId: change.NetworkId, SignerId: change.SignerId, earlierSignerIds: held.signerIds()}
		}
		self.pendingChanges[change.NetworkId] = change
	}()
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// The hint loop: noted changes, due expiry wakes and the closed gates' interval, then a wait for the next of them. No
// pass starts once the reconciler has ended, a wake or a due time taken as it ended included, since a pass reads the
// states the gate cache holds, which no dead context refuses, takes the noted changes off their list, and asks the
// cache to load a network whose state it lacks; an ended reconciler asks the clock for nothing.
func (self *GkmReconciler) run() {
	defer func() {
		if self.stopWatch != nil {
			self.stopWatch()
		}
	}()
	gateHintInterval := min(self.settings.PendingHintInterval, self.settings.DroppedLeafHintInterval)
	nextGateHint := self.clock.Now().Add(gateHintInterval)
	// select takes any of its ready cases at random: a wake or a due time taken as the reconciler ended reads as the end
	for self.ctx.Err() == nil {
		changes := map[sidecar.Id]*GkmStateChange{}
		resync := false
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			changes, self.pendingChanges = self.pendingChanges, changes
			resync, self.resyncPending = self.resyncPending, false
		}()
		if resync {
			for _, networkId := range self.state.Networks() {
				if _, ok := changes[networkId]; !ok {
					changes[networkId] = &GkmStateChange{NetworkId: networkId}
				}
			}
		}
		networkIds := []sidecar.Id{}
		for networkId := range changes {
			networkIds = append(networkIds, networkId)
		}
		slices.SortFunc(networkIds, func(a sidecar.Id, b sidecar.Id) int { return a.Cmp(b) })
		for _, networkId := range networkIds {
			self.reconcileNetwork(changes[networkId], false)
		}
		now := self.clock.Now()
		for _, networkId := range self.dueWakes(now) {
			self.reconcileNetwork(&GkmStateChange{NetworkId: networkId}, true)
		}
		self.sweepDueDelegationKeys(now)
		if !now.Before(nextGateHint) {
			self.rehintClosedGates()
			nextGateHint = now.Add(gateHintInterval)
		}
		self.passCount.Update(func(count int) int { return count + 1 })
		if self.ctx.Err() != nil {
			// a reconciler that ended as the pass ran asks the clock for nothing
			return
		}
		wakeAt := nextGateHint
		if earliest, ok := self.earliestWake(); ok && earliest.Before(wakeAt) {
			wakeAt = earliest
		}
		// for the wake's time itself (QD-1425), so a test that moves the clock once the pass is counted, before this
		// arms, cannot leave the wait late
		timeout := sidecar.ClockAfterAt(self.clock, wakeAt)
		self.idle.Set(true)
		select {
		case <-self.ctx.Done():
			return
		case <-self.wake:
		case <-timeout:
		}
		if self.ctx.Err() != nil {
			// a wake or a due time taken as the reconciler ended leaves it idle, as the end's case does
			return
		}
		self.idle.Set(false)
	}
}

// The networks whose expiry wake is due at now.
func (self *GkmReconciler) dueWakes(now time.Time) []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	networkIds := []sidecar.Id{}
	for networkId, entry := range self.networkEntries {
		if !entry.nextWake.IsZero() && !now.Before(entry.nextWake) {
			networkIds = append(networkIds, networkId)
		}
	}
	slices.SortFunc(networkIds, func(a sidecar.Id, b sidecar.Id) int { return a.Cmp(b) })
	return networkIds
}

// The earliest expiry wake of any network, or the earliest sweep of its key objects due where the reconciler holds its
// state: one past due, a sweep a full pass left, wakes the loop at once.
func (self *GkmReconciler) earliestWake() (time.Time, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	earliest, found := time.Time{}, false
	consider := func(at time.Time) {
		if !found || at.Before(earliest) {
			earliest, found = at, true
		}
	}
	for _, entry := range self.networkEntries {
		if !entry.nextWake.IsZero() {
			consider(entry.nextWake)
		}
		if entry.state != nil {
			consider(entry.delegationKeySweptAt.Add(self.settings.DelegationKeySweepInterval))
		}
	}
	return earliest, found
}

// Reads a network's state and judges each repo against the state last read: holders changed, or a gate closed,
// hints pending; a closed gate is kept for its interval; the next holder expiry sets the network's wake. wake is an
// expiry's wake, which checks every repo's gate though nothing in the log moved. A read with no state is read again
// later (failNetwork), and a wake's asks the state for it (the file header's networks row).
func (self *GkmReconciler) reconcileNetwork(change *GkmStateChange, wake bool) {
	networkId := change.NetworkId
	state, err := self.state.State(self.ctx, networkId)
	now := self.clock.Now()
	if err != nil || state == nil || state.View == nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm reconciler] a network's state did not load: %v", err)
		}
		if wake && self.loader != nil {
			// a wake needs the state: an evicted network's is asked for again, and its install's change reads it
			self.loader.Load(networkId)
		}
		self.failNetwork(networkId, wake, now)
		return
	}
	var previous *GkmNetworkState
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if entry, ok := self.networkEntries[networkId]; ok {
			previous = entry.state
			// a wake whose read found no state: this read checks what that wake would have
			wake = wake || entry.wakeOwed
		}
	}()
	configWriterIds := gkmConfigWriters(state)
	nextWake := time.Time{}
	for _, repoId := range state.RepoIds {
		repo := state.View.Repo(repoId)
		if repo == nil {
			continue
		}
		after, err := sidecar.KeyHolders(state.View, repoId, now)
		if err != nil {
			continue
		}
		holdersChanged := false
		shrinkMoved := false
		if previous != nil && previous.View.Repo(repoId) != nil {
			before, err := sidecar.KeyHolders(previous.View, repoId, now)
			holdersChanged = err != nil || !bytes.Equal(before.Sha256(), after.Sha256())
			shrinkMoved = previous.View.Repo(repoId).GetHoldersShrunkAt() != repo.GetHoldersShrunkAt()
		}
		newRepo := previous != nil && previous.View.Repo(repoId) == nil
		if previous == nil || newRepo || holdersChanged || shrinkMoved || wake || self.gateTracked(repoId) {
			closed, groupId, known, err := self.gateClosed(state.View, repoId, now)
			switch {
			case err != nil:
				self.trackUnread(networkId, repoId, holdersChanged, change.signerIds())
			case known:
				owed, owedSignerIds := self.gateOwed(repoId)
				signerIds := gkmSignersOnce(owedSignerIds, change.signerIds())
				dropped := self.holderDroppedSinceNewestEpoch(state.View, repoId, groupId, now)
				if holdersChanged || owed || closed || dropped {
					self.hintPending(state, repoId, groupId, signerIds, configWriterIds)
				}
				self.trackGate(networkId, repoId, closed, dropped, now)
			default:
				self.reconcileFormless(state, networkId, repoId, configWriterIds, now)
			}
		}
		expiry, found, err := sidecar.GkmHolderExpiry(state.View, repoId, now, now.Add(self.settings.ExpiryHorizon))
		if err == nil && found && (nextWake.IsZero() || expiry.Before(nextWake)) {
			nextWake = expiry
		}
	}
	if deleteAt, found := self.reconcileDelegationKeys(networkId, state, now); found && (nextWake.IsZero() || deleteAt.Before(nextWake)) {
		nextWake = deleteAt
	}
	if nextWake.IsZero() {
		// no expiry within the horizon: look again at its end
		nextWake = now.Add(self.settings.ExpiryHorizon)
	}
	self.setNetwork(networkId, state, nextWake)
}

// Keeps a network's state and wake, a nil state keeping the one held. A state ends the reads in a row that found
// none, and takes any wake one of them owed.
func (self *GkmReconciler) setNetwork(networkId sidecar.Id, state *GkmNetworkState, nextWake time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.networkEntryWithLock(networkId)
	if state != nil {
		entry.state = state
		entry.stateFailureCount = 0
		entry.wakeOwed = false
	}
	entry.nextWake = nextWake
}

// Notes a read that found no state of the network, keeping the state held: the next read PendingHintInterval on,
// doubling with each such read in a row up to StateRetryMaxInterval, or at a wake set sooner that is still ahead; and
// a wake's read owed to the next read that finds a state.
func (self *GkmReconciler) failNetwork(networkId sidecar.Id, wake bool, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.networkEntryWithLock(networkId)
	entry.stateFailureCount += 1
	retry := self.settings.PendingHintInterval
	for i := 1; i < entry.stateFailureCount && retry < self.settings.StateRetryMaxInterval; i += 1 {
		retry *= 2
	}
	retryAt := now.Add(min(retry, self.settings.StateRetryMaxInterval))
	if entry.nextWake.IsZero() || !entry.nextWake.After(now) || retryAt.Before(entry.nextWake) {
		entry.nextWake = retryAt
	}
	entry.wakeOwed = entry.wakeOwed || wake
}

// The network's entry, made when the reconciler holds none, forgetting another network first when full.
func (self *GkmReconciler) networkEntryWithLock(networkId sidecar.Id) *gkmReconcilerNetwork {
	entry, ok := self.networkEntries[networkId]
	if !ok {
		if self.settings.NetworkCount <= len(self.networkEntries) {
			for evictedNetworkId := range self.networkEntries {
				delete(self.networkEntries, evictedNetworkId)
				break
			}
		}
		entry = &gkmReconcilerNetwork{}
		self.networkEntries[networkId] = entry
	}
	return entry
}

// Notes each forwarding Delegation of the network's state that ended or was superseded, and queues for the deleter
// every key object of the network whose DelegationKeyRetention has run, the state's rows still holding its row or
// not: a row leaves the rows once retention passes its end by 4,096 positions (QD-648), which a busy network reaches
// within the day, and the end this process saw stays tracked until its object is gone (QD-675). Returns the earliest
// deletion still ahead, or a retry's, false for none. A queue that is full leaves the rest for a later pass, at the
// retry interval.
func (self *GkmReconciler) reconcileDelegationKeys(networkId sidecar.Id, state *GkmNetworkState, now time.Time) (time.Time, bool) {
	// the ended or superseded forwarding rows the state holds, by delegation_id, with when each ended
	ended := map[string]time.Time{}
	for _, row := range state.View.Delegations() {
		if !sidecar.ConfigDelegationRowForwards(row) {
			continue
		}
		// where it ended or was superseded, the earlier when both: from there its key object serves nothing a new
		// rotation seals
		ends := []uint64{}
		for _, position := range []uint64{row.GetEndedAt(), row.GetSupersededAt()} {
			if position != 0 {
				ends = append(ends, position)
			}
		}
		if len(ends) == 0 {
			continue
		}
		position := slices.Min(ends)
		endedAt := now
		if state.PositionTime != nil {
			if at, known := state.PositionTime(position); known && at.Before(now) {
				endedAt = at
			}
		}
		ended[string(row.GetDelegationId())] = endedAt
	}
	endedIds := []string{}
	for delegationId := range ended {
		endedIds = append(endedIds, delegationId)
	}
	slices.Sort(endedIds)
	due := []string{}
	next, found := time.Time{}, false
	later := func(at time.Time) {
		if !found || at.Before(next) {
			next, found = at, true
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		networkEnds := self.delegationKeyEnds[networkId]
		for _, delegationId := range endedIds {
			if _, tracked := networkEnds[delegationId]; tracked {
				continue
			}
			if self.settings.DelegationKeyTrackCount <= self.delegationKeyEndCount {
				// forget the objects already gone, so a full table takes new ends: one seen again costs a HEAD
				self.forgetDoneDelegationKeyEndsWithLock()
				networkEnds = self.delegationKeyEnds[networkId]
			}
			if self.settings.DelegationKeyTrackCount <= self.delegationKeyEndCount {
				later(now.Add(self.settings.DelegationKeyRetryInterval))
				continue
			}
			if networkEnds == nil {
				networkEnds = map[string]*gkmDelegationKeyEnd{}
				self.delegationKeyEnds[networkId] = networkEnds
			}
			networkEnds[delegationId] = &gkmDelegationKeyEnd{endedAt: ended[delegationId]}
			self.delegationKeyEndCount += 1
		}
		// every end tracked for the network, the ones whose rows have left the rows among them
		for delegationId, end := range networkEnds {
			if end.queued {
				continue
			}
			if end.done {
				if _, standing := ended[delegationId]; !standing {
					// its object is gone and no row names it, so nothing asks about it again
					delete(networkEnds, delegationId)
					self.delegationKeyEndCount -= 1
				}
				continue
			}
			deleteAt := end.endedAt.Add(self.settings.DelegationKeyRetention)
			if end.retryAt.After(deleteAt) {
				deleteAt = end.retryAt
			}
			if now.Before(deleteAt) {
				later(deleteAt)
				continue
			}
			due = append(due, delegationId)
		}
		if networkEnds != nil && len(networkEnds) == 0 {
			delete(self.delegationKeyEnds, networkId)
		}
	}()
	slices.Sort(due)
	for _, delegationId := range due {
		// marked before the deleter can take it, so its outcome is never overwritten
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if end, ok := self.delegationKeyEnds[networkId][delegationId]; ok {
				end.queued = true
			}
		}()
		select {
		case self.delegationKeyDeletes <- &gkmDelegationKeyDelete{networkId: networkId, delegationId: delegationId}:
		default:
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				if end, ok := self.delegationKeyEnds[networkId][delegationId]; ok {
					end.queued = false
				}
			}()
		}
		// a retry's wake, whether the deleter takes it now or a later pass does: a kept or failed deletion waits
		// DelegationKeyRetryInterval, and one done costs this pass nothing more
		later(now.Add(self.settings.DelegationKeyRetryInterval))
	}
	return next, found
}

// Forgets every tracked end whose object is gone, in every network. One whose row still stands is tracked again at
// its network's next pass, which costs a HEAD.
func (self *GkmReconciler) forgetDoneDelegationKeyEndsWithLock() {
	for networkId, networkEnds := range self.delegationKeyEnds {
		for delegationId, end := range networkEnds {
			if end.done {
				delete(networkEnds, delegationId)
				self.delegationKeyEndCount -= 1
			}
		}
		if len(networkEnds) == 0 {
			delete(self.delegationKeyEnds, networkId)
		}
	}
}

// The key objects' deleter: each queued deletion in turn, until the reconciler ends.
func (self *GkmReconciler) runDelegationKeyDeletes() {
	for {
		select {
		case <-self.ctx.Done():
			return
		case due := <-self.delegationKeyDeletes:
			if due.swept {
				self.deleteSweptDelegationKey(due.networkId, due.delegationId)
			} else {
				self.deleteDelegationKey(due.networkId, due.delegationId)
			}
			self.delegationKeyDeleteCount.Update(func(count int) int { return count + 1 })
		}
	}
}

// Deletions the deleter finished, done or kept, and a channel that closes at the next: what a test waits on.
func (self *GkmReconciler) DelegationKeyDeletes() (count int, changed chan struct{}) {
	return self.delegationKeyDeleteCount.Get()
}

// Deletes the key object of one tracked end. A key already gone is done; one a hold kept, or a failed deletion, is
// tried again after DelegationKeyRetryInterval.
func (self *GkmReconciler) deleteDelegationKey(networkId sidecar.Id, delegationId string) {
	var end *gkmDelegationKeyEnd
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		end = self.delegationKeyEnds[networkId][delegationId]
	}()
	if end == nil {
		return
	}
	done := self.deleteDelegationKeyObject(networkId, delegationId, true)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	end.queued = false
	end.done = done
	if !done {
		// the pass that queued this woke its network for a retry at about this time
		end.retryAt = self.clock.Now().Add(self.settings.DelegationKeyRetryInterval)
	}
}

// Deletes the key object a sweep found no row and no tracked end naming (QD-675). One a hold kept, or a failed
// deletion, waits for the network's next sweep, which finds it again.
func (self *GkmReconciler) deleteSweptDelegationKey(networkId sidecar.Id, delegationId string) {
	self.deleteDelegationKeyObject(networkId, delegationId, false)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if networkSweeps := self.delegationKeySweeps[networkId]; networkSweeps != nil {
		delete(networkSweeps, delegationId)
		if len(networkSweeps) == 0 {
			delete(self.delegationKeySweeps, networkId)
		}
	}
}

// Deletes one forwarding Delegation's key object in its network on the first cluster as unfunded P2 at rank
// retention, unless a hold covers the network, checked before and again when its turn in the budget comes. head first
// tells a key already gone, which costs no write. true once the object is gone; false when a hold kept it or the
// deletion failed.
func (self *GkmReconciler) deleteDelegationKeyObject(networkId sidecar.Id, delegationId string, head bool) bool {
	key, err := GkmDelegationKeyKey(networkId, []byte(delegationId))
	if err != nil {
		// an id no object is keyed by
		return true
	}
	cluster, err := self.blobs.FirstCluster()
	if err != nil {
		return false
	}
	held := func(ctx context.Context) bool {
		// held to its bound as the check returns: as the budget's recheck, just before the DELETE (owner decision 629)
		cover, err := self.holds.CoveringAtDelete(ctx, nil, networkId, sidecar.Id{})
		return err != nil || cover.Covered()
	}
	if held(self.ctx) {
		return false
	}
	if head {
		if _, err := cluster.Head(self.ctx, key); errors.Is(err, sidecar.ErrBlobNotFound) {
			return true
		} else if err != nil {
			return false
		}
	}
	grant, err := self.acquireSweepWrite(withGkmSweepHeld(self.ctx, held), cluster, sidecar.WriteP2RankRetention, self.settings.Service.Prices.delete())
	if err != nil {
		// a hold that came while it waited, or the budget or the reconciler ended: a later try
		return false
	}
	defer grant.Close()
	if err := deleteGkmObject(grant.Context(), cluster, key); err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm reconciler] a forwarding Delegation's key object did not delete: %v", err)
		}
		return false
	}
	return true
}

// QD-675's sweep at the reconciler's pass (QD-763): the key objects of each network whose state it holds and whose
// sweep is due at now, its first in this process or DelegationKeySweepInterval after its last, at most
// DelegationKeySweepNetworkCount networks a pass, the longest due first; the rest are due at the next pass, which
// comes at once. A network whose state it does not hold is never listed.
func (self *GkmReconciler) sweepDueDelegationKeys(now time.Time) {
	type dueSweep struct {
		networkId sidecar.Id
		state     *GkmNetworkState
		dueAt     time.Time
	}
	dueSweeps := []*dueSweep{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for networkId, entry := range self.networkEntries {
			if entry.state == nil {
				continue
			}
			dueAt := entry.delegationKeySweptAt.Add(self.settings.DelegationKeySweepInterval)
			if now.Before(dueAt) {
				continue
			}
			dueSweeps = append(dueSweeps, &dueSweep{networkId: networkId, state: entry.state, dueAt: dueAt})
		}
	}()
	slices.SortFunc(dueSweeps, func(a *dueSweep, b *dueSweep) int {
		if order := a.dueAt.Compare(b.dueAt); order != 0 {
			return order
		}
		return a.networkId.Cmp(b.networkId)
	})
	if self.settings.DelegationKeySweepNetworkCount < len(dueSweeps) {
		dueSweeps = dueSweeps[:self.settings.DelegationKeySweepNetworkCount]
	}
	for _, due := range dueSweeps {
		self.sweepNetworkDelegationKeys(due.networkId, due.state)
		// swept, or not judged, until its next interval: a failed LIST is tried then, as is a state whose newest
		// entry's time was unknown
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if entry, ok := self.networkEntries[due.networkId]; ok {
				entry.delegationKeySweptAt = now
			}
		}()
	}
}

// One network's sweep: one LIST of gkm/dkey/<network_id>/, paged, and each object that no forwarding row in state's
// rows and no tracked end names handed to the deleter at once. An object written at or after the time of state's
// newest entry, less DelegationKeySweepClockSkew, stays, and so does every object when that time is unknown, since
// its row may be one the state has not reached; so does a key in no form this family writes, and one a sweep already
// handed over and the deleter has not finished. A full queue leaves the rest for the network's next sweep.
func (self *GkmReconciler) sweepNetworkDelegationKeys(networkId sidecar.Id, state *GkmNetworkState) {
	if state == nil || state.View == nil || state.PositionTime == nil {
		return
	}
	newestAt, known := state.PositionTime(state.View.Pin().GetVersion())
	if !known {
		return
	}
	writtenBefore := newestAt.Add(-self.settings.DelegationKeySweepClockSkew)
	cluster, err := self.blobs.FirstCluster()
	if err != nil {
		return
	}
	prefix := GkmDelegationKeyNetworkPrefix(networkId)
	infos, err := listGkmKeys(self.ctx, cluster, prefix, self.settings.Service.ListPageCount, self.settings.UnitKeyMaxCount)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm reconciler] a network's forwarding key objects did not list: %v", err)
		}
		return
	}
	// every forwarding row names its object, live, ended or superseded: an ended one goes on its end's schedule
	namedIds := map[string]bool{}
	for _, row := range state.View.Delegations() {
		if sidecar.ConfigDelegationRowForwards(row) {
			namedIds[string(row.GetDelegationId())] = true
		}
	}
	for _, info := range infos {
		delegationIdBytes, ok := parseGkmDelegationKeyListKey(prefix, info.Key)
		if !ok || namedIds[string(delegationIdBytes)] || !info.LastModified.Before(writtenBefore) {
			continue
		}
		delegationId := string(delegationIdBytes)
		handed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if _, tracked := self.delegationKeyEnds[networkId][delegationId]; tracked {
				// an end this process saw: its object goes on that end's schedule
				return false
			}
			networkSweeps := self.delegationKeySweeps[networkId]
			if networkSweeps[delegationId] {
				return false
			}
			if networkSweeps == nil {
				networkSweeps = map[string]bool{}
				self.delegationKeySweeps[networkId] = networkSweeps
			}
			networkSweeps[delegationId] = true
			return true
		}()
		if !handed {
			continue
		}
		select {
		case self.delegationKeyDeletes <- &gkmDelegationKeyDelete{networkId: networkId, delegationId: delegationId, swept: true}:
		default:
			// the deleter's queue is full: the network's next sweep finds this and the rest again
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				delete(self.delegationKeySweeps[networkId], delegationId)
				if len(self.delegationKeySweeps[networkId]) == 0 {
					delete(self.delegationKeySweeps, networkId)
				}
			}()
			return
		}
	}
}

// The formless row of the file header for one repo gkm holds no form of: while it stands keying and a sidecar with
// no leaf created it, pending to the config writers, or for an agents' enclave's agent repo to its sponsor's devices that
// administer it, naming no group, and the repo watched for its interval; while it is not placed yet, watched with no
// hint; once it has a form, is active or is gone, or a member device created it, or an agents' enclave whose admission
// ended, forgotten. A read that fails keeps it watched, so nothing is decided on a guess.
func (self *GkmReconciler) reconcileFormless(state *GkmNetworkState, networkId sidecar.Id, repoId sidecar.Id, configWriterIds []sidecar.Id, now time.Time) {
	enclaveRepo, enclaveCreated := sidecar.GkmEnclaveAgentRepoAt(state.View, repoId, now)
	if enclaveCreated && enclaveRepo.Ended {
		// nobody forms the group of an incarnation that ended: its successor's agents get repos of their own
		self.trackFormless(networkId, repoId, false, now)
		return
	}
	watch, hint := self.formlessAgentRepo(state.View, repoId)
	if hint {
		formerIds := configWriterIds
		if enclaveCreated {
			// an enclave's agent repo is its sponsor's, whose devices may write no config (DESIGN-COMPUTE §16.6)
			formerIds = enclaveRepo.FormerIds
		}
		self.sendHint(formerIds, protocol.GkmHintKind_GKM_HINT_PENDING, nil)
	}
	self.trackFormless(networkId, repoId, watch, now)
}

// Whether a repo with no form is still to be watched, and whether its hint is due now: placed, keying, still with no
// form, and created by a sidecar with no leaf at view, a tagged or ephemeral one, by place/'s creator, which evs
// writes from the creating token (QD-638).
func (self *GkmReconciler) formlessAgentRepo(view sidecar.GkmAuthView, repoId sidecar.Id) (watch bool, hint bool) {
	ctx := self.ctx
	if repo := view.Repo(repoId); repo == nil || repo.GetDeletion() != nil {
		return false, false
	}
	cluster, place, err := self.places.Cluster(ctx, repoId)
	switch {
	case errors.Is(err, sidecar.ErrEvsRepoNotPlaced):
		// its RepoCreate is in the log and evs has not placed it yet
		return true, false
	case err != nil:
		return true, false
	}
	creator := view.SidecarRow(place.CreatorSidecarId)
	if creator == nil || (len(creator.GetTagIds()) == 0 && !creator.GetEphemeral()) {
		// a member device forms its own repo's group (KF1); a creator the state does not hold yet is looked at again
		return creator == nil, false
	}
	_, found, err := gkmNewestFormGroup(ctx, cluster, repoId, self.settings.Service)
	if err != nil {
		return true, false
	}
	if found {
		return false, false
	}
	maxByteCount := self.settings.Service.RepoObjectMaxByteCount
	objectBytes, _, err := readGkmObject(ctx, cluster, GkmEvsRepoKey(repoId), maxByteCount)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		// placed and not yet written: evs writes repo/ just after place/
		return true, false
	}
	if err != nil {
		return true, false
	}
	object, err := parseGkmEvsRepoObject(repoId, objectBytes, maxByteCount)
	if err != nil || object.GetState() != protocol.EvsRepoState_EVS_REPO_KEYING {
		return err != nil, false
	}
	return true, true
}

// Watches a repo with no form at its interval, PendingHintInterval, or forgets it.
func (self *GkmReconciler) trackFormless(networkId sidecar.Id, repoId sidecar.Id, watch bool, hintedAt time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !watch {
		if gate, ok := self.closedGates[repoId]; ok && (gate.formless || gate.unread) {
			delete(self.closedGates, repoId)
		}
		return
	}
	if _, ok := self.closedGates[repoId]; !ok && self.settings.ClosedGateCount <= len(self.closedGates) {
		return
	}
	self.closedGates[repoId] = &gkmClosedGate{networkId: networkId, hintedAt: hintedAt, interval: self.settings.PendingHintInterval, formless: true}
}

// Whether a repo's gate is tracked as closed.
func (self *GkmReconciler) gateTracked(repoId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.closedGates[repoId]
	return ok
}

// Whether a repo's writers have not been hinted yet of a change of holders, and the signers of each such change's entry.
func (self *GkmReconciler) gateOwed(repoId sidecar.Id) (owed bool, signerIds []sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if gate, ok := self.closedGates[repoId]; ok {
		return gate.owed, gate.owedSignerIds
	}
	return false, nil
}

// Keeps a repo whose gate the store did not read, so nothing is hinted on a guess and it is read again at the next
// interval; owed keeps a change of holders, signerIds', for the hint that goes once it is, beside those kept before.
func (self *GkmReconciler) trackUnread(networkId sidecar.Id, repoId sidecar.Id, owed bool, signerIds []sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gate, ok := self.closedGates[repoId]
	if !ok {
		if self.settings.ClosedGateCount <= len(self.closedGates) {
			return
		}
		// no hint went, so it is due at the next interval's pass
		gate = &gkmClosedGate{networkId: networkId, interval: self.settings.PendingHintInterval, unread: true}
		self.closedGates[repoId] = gate
	}
	if owed {
		gate.owed, gate.owedSignerIds = true, gkmSignersOnce(gate.owedSignerIds, signerIds)
	}
}

// Tracks a repo whose writers are owed a repeated hint, its last sent at hintedAt, or forgets it: its gate closed,
// or a holder dropped since its newest epoch's pin and time (H1).
func (self *GkmReconciler) trackGate(networkId sidecar.Id, repoId sidecar.Id, closed bool, dropped bool, hintedAt time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !closed && !dropped {
		delete(self.closedGates, repoId)
		return
	}
	if _, ok := self.closedGates[repoId]; !ok && self.settings.ClosedGateCount <= len(self.closedGates) {
		return
	}
	interval := self.settings.PendingHintInterval
	if !closed || dropped && self.settings.DroppedLeafHintInterval < interval {
		interval = self.settings.DroppedLeafHintInterval
	}
	self.closedGates[repoId] = &gkmClosedGate{networkId: networkId, hintedAt: hintedAt, interval: interval}
}

// Re-checks each tracked gate at its network's last state, hinting pending again while it stays closed.
func (self *GkmReconciler) rehintClosedGates() {
	type trackedGate struct {
		repoId    sidecar.Id
		networkId sidecar.Id
		state     *GkmNetworkState
	}
	gates := []*trackedGate{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		now := self.clock.Now()
		for repoId, gate := range self.closedGates {
			entry, ok := self.networkEntries[gate.networkId]
			if !ok || entry.state == nil {
				delete(self.closedGates, repoId)
				continue
			}
			if now.Sub(gate.hintedAt) < gate.interval {
				// hinted within its interval, as a change's pass just did
				continue
			}
			gates = append(gates, &trackedGate{repoId: repoId, networkId: gate.networkId, state: entry.state})
		}
	}()
	now := self.clock.Now()
	for _, gate := range gates {
		closed, groupId, known, err := self.gateClosed(gate.state.View, gate.repoId, now)
		if err != nil {
			// kept as it stands, and read again at the next interval
			continue
		}
		if !known {
			self.reconcileFormless(gate.state, gate.networkId, gate.repoId, gkmConfigWriters(gate.state), now)
			continue
		}
		dropped := self.holderDroppedSinceNewestEpoch(gate.state.View, gate.repoId, groupId, now)
		owed, signerIds := self.gateOwed(gate.repoId)
		if closed || dropped || owed {
			self.hintPending(gate.state, gate.repoId, groupId, signerIds, gkmConfigWriters(gate.state))
		}
		self.trackGate(gate.networkId, gate.repoId, closed, dropped, now)
	}
}

// H1's condition (DESIGN-DETAILS 6.2.3): whether view shows a key holder of the repo dropped since the newest
// epoch's auth pin and time, by a shrink past that pin or an expiry after that time, the test that classes a commit
// as a Remove (sidecar.GkmRemoveDue). false when the group has no epoch gkm can read a pin from, a re-form's epoch
// 0 among them, or a read failed: nothing is hinted on a guess.
func (self *GkmReconciler) holderDroppedSinceNewestEpoch(view sidecar.GkmAuthView, repoId sidecar.Id, groupId sidecar.Id, now time.Time) bool {
	if !self.settings.Service.DraftMls {
		return false
	}
	ctx := self.ctx
	cluster, _, err := self.places.Cluster(ctx, repoId)
	if err != nil {
		return false
	}
	infos, err := listGkmKeys(ctx, cluster, GkmEpochPrefix(groupId), self.settings.Service.ListPageCount, self.settings.UnitKeyMaxCount)
	if err != nil || len(infos) == 0 {
		return false
	}
	objectBytes, _, err := readGkmObject(ctx, cluster, infos[len(infos)-1].Key, self.settings.Service.ObjectMaxByteCount)
	if err != nil {
		return false
	}
	object, err := parseGkmEpochObject(objectBytes)
	if err != nil || object.GetHeader().GetAuth() == nil {
		return false
	}
	dropped, err := sidecar.GkmRemoveDue(view, repoId, object.GetHeader().GetAuth(), time.UnixMilli(object.GetTimeMs()), now)
	return err == nil && dropped
}

// Whether a repo's write gate is closed at now in view: its newest group's newest generation does not cover a shrink
// or an expiry the state shows, or its pin is a fork's (§10.6's gate; sidecar.GkmGateCheck). known is false when
// gkm holds no form or generation of the repo yet, so nothing is hinted on its account, and err is a read that failed.
func (self *GkmReconciler) gateClosed(view sidecar.GkmAuthView, repoId sidecar.Id, now time.Time) (closed bool, groupId sidecar.Id, known bool, err error) {
	ctx := self.ctx
	cluster, _, err := self.places.Cluster(ctx, repoId)
	if errors.Is(err, sidecar.ErrEvsRepoNotPlaced) {
		return false, sidecar.Id{}, false, nil
	}
	if err != nil {
		return false, sidecar.Id{}, false, err
	}
	groupId, found, err := gkmNewestFormGroup(ctx, cluster, repoId, self.settings.Service)
	if err != nil || !found {
		return false, sidecar.Id{}, false, err
	}
	facts, found, err := gkmNewestGenerationFacts(ctx, cluster, groupId, self.settings.Service)
	if err != nil || !found {
		return false, groupId, false, err
	}
	gateErr := sidecar.GkmGateCheck(view, repoId, facts.auth, time.UnixMilli(facts.timeMs), now)
	return errors.Is(gateErr, sidecar.ErrGkmGateClosed), groupId, true, nil
}

// The writers of the network's config repo, which a directory or listeners group's pending hint goes to (§10.9;
// DESIGN-COMPUTE §26.6).
func gkmConfigWriters(state *GkmNetworkState) []sidecar.Id {
	for _, repoId := range state.RepoIds {
		if repo := state.View.Repo(repoId); repo != nil && repo.GetKind() == protocol.RepoKind_REPO_KIND_CONFIG {
			return state.View.RepoWriters(repoId)
		}
	}
	return nil
}

// pending on the per-client gkm topic about a repo's group: to its writers, those of signerIds among them first, or in
// the directory group and the listeners repo's to signerIds and the config writers (§10.6's pending changes, §10.9's
// directory row; DESIGN-COMPUTE §26.6).
func (self *GkmReconciler) hintPending(state *GkmNetworkState, repoId sidecar.Id, groupId sidecar.Id, signerIds []sidecar.Id, configWriterIds []sidecar.Id) {
	recipientIds := []sidecar.Id{}
	directory := gkmDirectoryRepo(state.View.Repo(repoId))
	writerIds := state.View.RepoWriters(repoId)
	if directory {
		writerIds = configWriterIds
	}
	for _, signerId := range signerIds {
		if directory || slices.Contains(writerIds, signerId) {
			recipientIds = append(recipientIds, signerId)
		}
	}
	for _, writerId := range writerIds {
		if !slices.Contains(recipientIds, writerId) {
			recipientIds = append(recipientIds, writerId)
		}
	}
	self.sendHint(recipientIds, protocol.GkmHintKind_GKM_HINT_PENDING, &groupId)
}

// Sends one work hint on the per-client gkm topic, versioned by the clock in µs (§6.8), under HintTimeout. A failure
// is logged and passed over: the next interval, or the clients' hourly resync, covers it.
func (self *GkmReconciler) sendHint(sidecarIds []sidecar.Id, kind protocol.GkmHintKind, groupId *sidecar.Id) {
	push := self.host.Push
	if push == nil || len(sidecarIds) == 0 {
		return
	}
	body, err := gkmHintBody(groupId, 0, kind, nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.settings.HintTimeout, cancel)
	defer stop()
	connectSidecarIds := make([]connect.Id, len(sidecarIds))
	for i, sidecarId := range sidecarIds {
		connectSidecarIds[i] = connect.Id(sidecarId)
	}
	hint := &sidecar.ClientHint{
		Topic:   sidecar.PushTopicGkm,
		Version: uint64(max(1, self.clock.Now().UnixMicro())),
		Kind:    uint32(protocol.MessageType_GKM_HINT),
		Body:    body,
	}
	if err := push.HintSidecars(ctx, connectSidecarIds, hint); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm reconciler] a %s hint to %d sidecars failed: %v", kind, len(sidecarIds), err)
	}
}

// The group a repo's newest GroupForm names, read fresh: found false for a repo with none yet.
func gkmNewestFormGroup(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, settings *GkmServiceSettings) (sidecar.Id, bool, error) {
	form, err := readGkmLatestForm(ctx, cluster, repoId, settings, settings.ObjectMaxByteCount)
	if err != nil || form == nil {
		return sidecar.Id{}, false, err
	}
	return form.GroupId, true, nil
}

// RepoAckKeys returns the Redis acknowledgment hash for each group whose
// stored GroupForm and owner name repoId on this cluster, including groups preceding a re-form.
// This read-only inventory cannot establish exclusive ownership across metadata clusters.
func RepoAckKeys(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id) ([]string, error) {
	forms, err := readGkmRepoGroups(ctx, cluster, repoId, DefaultGkmServiceSettings(), gkmAckInventory)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(forms))
	for _, form := range forms {
		keys = append(keys, GkmAckRedisKey(form.groupId))
	}
	return keys, nil
}

// Only the identifiers survive a form read. An absent marker on a final shred can be the interrupted
// deletion of a form after its marker. It never authorizes a group, recovery or Redis deletion.
type gkmRepoGroup struct {
	seq     uint64
	groupId sidecar.Id
	owned   bool
}

type gkmInventoryKind int

const (
	gkmAckInventory gkmInventoryKind = iota
	gkmShredInventory
	gkmFinalShredInventory
)

// Checks the complete inventory before a caller acts. Read owners from storage without the service's
// process cache and keep at most FormMaxCount small references, even for a history of legacy forms.
func readGkmRepoGroups(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, settings *GkmServiceSettings, kind gkmInventoryKind) ([]gkmRepoGroup, error) {
	numbers, err := gkmFormNumbers(ctx, cluster, repoId, settings)
	if err != nil || len(numbers) == 0 {
		return nil, err
	}
	repo, err := readGkmRepo(ctx, cluster, repoId, settings.RepoObjectMaxByteCount)
	var networkId sidecar.Id
	switch {
	case err == nil:
		networkId, err = sidecar.IdFromBytes(repo.GetNetworkId())
		if err != nil || networkId == (sidecar.Id{}) {
			return nil, fmt.Errorf("%w: invalid repository network", errGkmStoreFault)
		}
	case kind == gkmAckInventory && errors.Is(err, errGkmRepoNotFound):
		// A read-only placement snapshot can have forms and markers without repo/.
		// The first marker then sets the network all the others must name.
	default:
		return nil, err
	}
	groups := make([]gkmRepoGroup, 0, len(numbers))
	for _, seq := range numbers {
		form, err := readGkmForm(ctx, cluster, repoId, seq, settings.ObjectMaxByteCount)
		if err != nil {
			return nil, err
		}
		owner, err := readGkmGroupOwner(ctx, cluster, form.GroupId, settings.ObjectMaxByteCount)
		if err != nil {
			return nil, err
		}
		if owner == nil {
			if kind != gkmFinalShredInventory {
				return nil, fmt.Errorf("%w: missing group owner", errGkmStoreFault)
			}
		} else {
			id, err := sidecar.IdFromBytes(owner.networkId)
			if owner.repoId != repoId || err != nil || id == (sidecar.Id{}) || networkId != (sidecar.Id{}) && id != networkId {
				return nil, fmt.Errorf("%w: the group owner does not match the repository and network", errGkmStoreFault)
			}
			networkId = id
		}
		groups = append(groups, gkmRepoGroup{seq: seq, groupId: form.GroupId, owned: owner != nil})
	}
	return groups, nil
}

// The facts of a group's newest generation, by one listing of gen/ and one read, through the accessor: found false
// for a group with none.
func gkmNewestGenerationFacts(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, settings *GkmServiceSettings) (*gkmGenerationFacts, bool, error) {
	generations, err := listGkmGenerations(ctx, cluster, groupId, 0, settings.ListPageCount, settings.GenerationListMaxCount)
	if err != nil || len(generations) == 0 {
		return nil, false, err
	}
	objectBytes, err := readGkmGeneration(ctx, cluster, groupId, generations[len(generations)-1], settings.StatementMaxByteCount)
	if err != nil {
		return nil, false, err
	}
	facts, err := parseGkmGenerationFacts(objectBytes)
	if err != nil {
		return nil, false, err
	}
	return facts, true, nil
}
