//go:build !ios_extension && !sidecar_http

// The bridge component (DESIGN-DETAILS 12.2.5; BRIDGE-M4-17): the root's half of the bridge on a daemon. It follows the
// network's config, compiles it (bridge_compile.go) and feeds the device role's sink, device.Bridge through cli/'s
// adapter, and on each client generation serves bridge flows through a provider whose NAT carries the sink's hook. An
// app builds none (DESIGN-DETAILS 4.7): its VPN component's Forwarder is the sink's producer there.
//
// One goroutine, run, owns every call into the sink, so they are ordered:
//
//	entries   the config client's entry callback only moves a position, since it must not block; run hands the sink
//	          every entry above the newest it holds, read from the client's log, which keeps an entry before its
//	          callbacks run, with ApplyDeltas, then each denial the judge decided at an entry to Revoke at that entry's
//	          own position, never 0 (12.2.5's "a denial is held at its own position")
//	compile   wanted by an entry that is not a pure denial, by a device's or a member's revocation, whose names and
//	          addresses leave the state with it, by a base, by a binding that arrived, and by a rule judged once its key
//	          came, at a pin compiled before; coalesced for
//	          CompileDelay, at most one each CompileMinInterval, retried at CompileRetryInterval doubling to
//	          CompileRetryMaxInterval after an error, which changes nothing but an alarm, and after a result the
//	          device role's store did not keep, as on a full disk; a result goes to SetState
//	          with the log run from its base through its pin, and a compile that captured a lower pin than the state
//	          in force is dropped by the posture whole. A save's new base stands before this device has read its rules'
//	          ports and prefixes, so the compile waits for them, at most DetailTimeout, while the state in force keeps
//	          its flows; and one that ran without them runs again once they are read (detailWaits)
//	attach    per client generation (12.2.5's gate): the NAT with the hook in its settings, never installed after;
//	          the catch-up, every entry above the sink's state pin replayed with its denials, waiting for the client's
//	          follow where its store lagged the posture's and alarming catch_up_waiting after CatchUpAlarmTimeout; a
//	          compile at the tip where one can run; and only then the provider, so no frame reaches the NAT before it
//	shares    each state the device role takes in force, and each GrantRevoke of a served share's grant, moves the hold
//	          of FriendsAndFamily on every generation's dispatcher, held while a share this host serves stands
//	          (bridge_share.go)
//
// A wanted compile, and a failed one's retry, are dated by a reading of the clock taken before what caused them could
// be seen, never after, as the Forwarder's are (bridge_forward.go): the entries run takes before the sink is handed
// them, since it shows a delta's pin before ApplyDeltas returns and a denial before Revoke does; a device role before
// it is set and anchored; a binding pass before its first fetch; a retry before the failure is counted or its alarms
// raised. Whoever sees the cause may move a test's clock at once, and a reading after that move would date the compile
// past it by the move, which a clock moved once to the time it expects never reaches (wantCompileAt; QD-1425's race
// one step earlier).
//
// The bindings a compile waits for are fetched on a goroutine of their own (GET /sidecar/identity), verified under the
// identity key the config admits (VerifyBridgeBinding), kept in the cache and the component's store, and only change
// the compile's inputs. So are the exits the person chose for models, which a compile takes as last read, and a change
// of which wants another, the binding of a client the device role refused, and the current one of the target of a
// link that was refused or got no session (bridge_refused_client.go). A read of any of them that api does not answer, a
// peer's first binding among them, is tried again after CompileRetryInterval, doubling to CompileRetryMaxInterval, with
// no compile and no refusal; api's answer that it has none is asked for again by the next compile or refresh alone. A
// refresh comes BindingRefreshInterval after api's last answer, whatever passes a compile or a refusal woke meanwhile.
// Community paired reach answers are fetched separately and refreshed on storage changes.
// Logs and alarms name opaque ids, never a prefix, an address or a name (I-13).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The bridge component is not serving, or was given nothing to feed.
var ErrBridgeComponentClosed = errors.New("bridge component closed")

// The device role's store did not keep what the role was handed, as on a full disk, so the role stands as it did. It
// would have taken it otherwise, and is handed it again, where a state it refuses waits for another state.
var ErrBridgeStateNotKept = errors.New("the bridge's device role kept nothing")

// Section 4's ForwarderSink (bridge_forward.go) with Revoke and EgressHook (DESIGN-DETAILS 12.2.5): what device.Bridge
// is to its producers. cli/ adapts device.Bridge to it for ur tun. The component calls it from one goroutine. SetPending
// and SetState answer ErrBridgeStateNotKept where the role's store failed.
type BridgeStateSink interface {
	ForwarderSink
	// n is the denial's own position, never 0.
	Revoke(statementType bridge.SignedType, id []byte, n uint64) error
	EgressHook() connect.EgressHook
}

// What the component reads of the network's config: TEAM-M2-10's ConfigClient is one. The log's State and Pin are read
// from any goroutine; its kept entries only on the follower's, in an entry callback, or through BridgeEntries.
type BridgeConfigSource interface {
	// The client's log, nil before its first read or restore. It runs ahead of KeptState while a run of entries applies.
	Log() *ConfigLog
	// The newest state whose entries the client kept, nil before one: the one the component compiles and catches up to,
	// since the device role keeps its pin and a client that restarts comes back with no newer state (12.2.5's start).
	KeptState() *ConfigState
	// Runs callback on the follower's goroutine after each applied entry, the entry kept first; the returned function
	// removes it.
	AddEntryCallback(callback SidecarAuthorityEntryFunction) func()
	// Runs callback once KeptState holds the verdicts of rules whose key came after their entries, at the pin it had; the
	// returned function removes it.
	AddBridgeJudgedCallback(callback func()) func()
	// The state at or past n, once the client's follow reaches it.
	WaitFor(ctx context.Context, n uint64) (*ConfigState, error)
	// The entries the client keeps in [from, through], each with the denials it carried, from the first it keeps to
	// the first gap. It waits for no follow.
	BridgeEntries(from uint64, through uint64) []*BridgeConfigEntry
}

// One entry of the log as the component hands it to the sink.
type BridgeConfigEntry struct {
	N uint64
	// The AuthEntry as the log keeps it, verbatim. Nil for one past a hold, which brings its denials alone.
	EntryBytes []byte
	// The denials it carried as the judge decided them, each held at N.
	Denials []BridgeDenial
	// Whether it carried denials and nothing else, so it wants no compile, unless one revokes a device or a member.
	Pure bool
	// Whether it was read past a hold (config_held.go), so the log may still bring what stands up to there.
	PastHold bool
}

// One denial an entry carried: what BridgeStateSink.Revoke takes.
type BridgeDenial struct {
	// SIGNED_SIDECAR_REVOKE, SIGNED_MEMBER_REVOKE, SIGNED_SUSPEND, SIGNED_GRANT_REVOKE or a resetting
	// SIGNED_BRIDGE_WITHDRAW.
	Type bridge.SignedType
	// The sidecar_id, member_id, subject, grant_id or rule_id it names.
	Id []byte
}

// Tunables of the bridge component (DESIGN-DETAILS 12.2.2's settings row).
type BridgeComponentSettings struct {
	// How long a wanted compile waits for more wants to coalesce with: 100 ms.
	CompileDelay time.Duration
	// The least time between two compiles' starts: 1 s.
	CompileMinInterval time.Duration
	// The first retry after a compile's error, doubling to CompileRetryMaxInterval: 5 s to 5 min.
	CompileRetryInterval    time.Duration
	CompileRetryMaxInterval time.Duration
	// The longest a compile waits for the ports and prefixes of a new base's rules, from the first base that left it
	// waiting, before it runs closed without them: 3 s, so a device still acts on a change within 5 s of it.
	DetailTimeout time.Duration
	// How long a start's catch-up waits for the client's follow to reach the posture's pin before it alarms
	// catch_up_waiting: 30 s. It waits on after the alarm; the provider is never built before the catch-up.
	CatchUpAlarmTimeout time.Duration
	// The longest a WindowDelegation this sidecar signs lives: 168 h, the longest a window client does (§7.4).
	WindowDelegationMaxLifetime time.Duration
	// How long after api last answered for a binding it is fetched again: 6 h.
	BindingRefreshInterval time.Duration
	// How long a client id stays among a subject's after it stopped being current: 7 days (QD-161).
	BindingRetainTimeout time.Duration
	// The most client ids kept a subject, the current one included: 16.
	BindingMaxCount int
	// The longest one binding fetch runs: 30 s.
	BindingFetchTimeout time.Duration
	// The most clients and link targets the device role refused that wait for their lookup (bridge_refused_client.go): 64.
	RefusedClientMaxCount int
	// The longest an island waits for a paired device's reach answer: 10 s.
	PairedReachTimeout time.Duration
	// The time between a reach pass and the next refresh while on an island: 30 s.
	PairedReachRefreshInterval time.Duration
	// How often the rows of the shares this host serves are fetched again, beside each a compile waits for: 1 h
	// (DESIGN-DETAILS 12.2.2's ShareTableRefreshInterval).
	ShareTableRefreshInterval time.Duration
	// How often a host that serves a share asks whether it still stands (bridge_share_watch.go): 1 min. Non-positive never
	// asks between two fetches of the rows.
	ShareWatchInterval time.Duration
	// The table view's own settings; nil is its defaults.
	ShareTables *BridgeShareTableViewSettings
	// This host claims an address with nobody asking, as its listeners would use one: false, since §22.9's Browsers check
	// fails (plan-BRIDGE-small-readings #18). ur tun ip auto, which the person types, doesn't read it.
	AutoAddressEnabled bool
	// The compile's ledger and own settings. Nil is each one's defaults.
	Ledger  *BridgeLedgerSettings
	Compile *BridgeCompileSettings
	// The provider NAT's settings, whose EgressHook the component sets on a copy, and the provider's. Nil is connect's
	// defaults.
	Nat      *connect.LocalUserNatSettings
	Provider *connect.RemoteUserNatProviderSettings
}

// DESIGN-DETAILS 12.2.2's values.
func DefaultBridgeComponentSettings() *BridgeComponentSettings {
	return &BridgeComponentSettings{
		CompileDelay:                100 * time.Millisecond,
		CompileMinInterval:          1 * time.Second,
		CompileRetryInterval:        5 * time.Second,
		CompileRetryMaxInterval:     5 * time.Minute,
		DetailTimeout:               3 * time.Second,
		CatchUpAlarmTimeout:         30 * time.Second,
		WindowDelegationMaxLifetime: 168 * time.Hour,
		BindingRefreshInterval:      6 * time.Hour,
		BindingRetainTimeout:        7 * 24 * time.Hour,
		BindingMaxCount:             16,
		BindingFetchTimeout:         30 * time.Second,
		RefusedClientMaxCount:       64,
		PairedReachTimeout:          10 * time.Second,
		PairedReachRefreshInterval:  30 * time.Second,
		ShareTableRefreshInterval:   time.Hour,
		ShareWatchInterval:          time.Minute,
		AutoAddressEnabled:          false,
	}
}

// What a bridge component is built over.
type BridgeComponentArgs struct {
	NetworkId Id
	// This sidecar's identity: its ids and public keys. Nil is each generation's.
	Identity func() *SidecarIdentity
	// The network's config.
	Config BridgeConfigSource
	// Reads the head a base names. Nil compiles nothing: the sink stays as its posture has it.
	Heads ConfigHeadReader
	// A base's rows, for the log runs the sink verifies.
	Rows ConfigRowsSource
	// The config's generation keys, nil for one not held.
	RepoKeyAt func(generation uint64) *EvsRepoKey
	// AclFollower's local policy, nil with no document or before it compiles.
	AclLocal func() *AclLocalPolicy
	// Closed once AclLocal answers another policy. With nil no compile waits for one, and the next compile reads it.
	AclLocalChanged func() <-chan struct{}
	// Devices selected by name in the person's model settings, nil for none.
	ModelExitIds func(context.Context) []Id
	// Takes every advertiser's subnet routes in force at each state the component compiles that the device role then
	// holds in force, for the host's AclEngine (AclEngine.InstallRoutes; owner decision 575), so ur bridge's previews
	// and MCP's acl_check answer a route rule that names no prefix by the routes the device role enforces: a state the
	// role drops or refuses hands none. Nil asks the compile for none. Called on the compile's goroutine with no lock
	// held, so it must not block.
	ServedRoutes func(servedRoutes *AclServedRoutes)
	// Rule 0's input, DaemonLocalListen's binds, host:port. Nil for none.
	DaemonListeners func() []string
	// The zones the names answer under (§12.9), the network's label's first, read at each compile and each listing
	// (Sidecar.PrivateNameZones): the label may land after the bridge starts, and RefreshNameZones then asks for a
	// compile. Nil and an empty answer give no private names. And the labels the zone publishes, which no client name
	// shadows. Both until SetNameZones gives others.
	NameZones      func() []string
	PublishedNames func() []string
	// The network's acknowledgment of listeners:publish, read at each compile (Sidecar.ListenersNetworkAck), which the
	// implicit document's listeners rule admits tagged sources under alone (BridgeCompileLocal.ListenersNetworkAck). Nil
	// reads none standing, so that rule gives no row.
	ListenersNetworkAck func(ctx context.Context) *BridgeListenersNetworkAck
	// The daemon's island pairing engine. Nil when the component has no source of verified paired reach.
	Pairing BridgePairingSource
	// Called at each Attach, before the generation's gate, with its env: a host's link builder takes the generation's
	// api and client from it. Nil for none.
	OnAttach func(env *SidecarEnv)
	// RecordReach.Note of the network's record, which the device role's reach events are noted to (bridge_reach.go).
	// Nil takes no events: they wait in the device role, bounded.
	Reach func(note *RecordReachNote) error
	// A grant's owner, approver and action by its id, for its receipts. Nil, or a nil answer, leaves them empty.
	ReachGrant func(grantId []byte) *BridgeReachGrant
	// RecordModels.InForce: the model manifest in force for a forward's port on this host. Nil names none.
	ReachManifest func(port uint32) *RecordContentRef
	// Raises bridge_alarm. Nil drops it.
	Emit SidecarEventFunction
	// Where the rows of the shares this host serves are fetched from (BridgeShareTableView); nil is the generation's
	// api, GET /network/bridge/share/<share_id>.
	ShareRows BridgeShareRowSource
	Clock     Clock
	Log       Logger
	Settings  *BridgeComponentSettings

	// tests stand in for connect's NAT and provider; nil is connect's
	parts *bridgeProviderParts
}

// What `ur bridge` and the daemon's status read of the component.
type BridgeComponentStatus struct {
	// Whether a device role is set, and whether the current generation's provider serves.
	DeviceRole bool
	Serving    bool
	// The sink's decision.
	Decision BridgeSinkDecision
	// The newest compile handed to the sink: its pin, its digest, what it waited for and alarmed on.
	CompiledPin *bridge.AuthPin
	Digest      [32]byte
	Waits       []BridgeCompileWait
	Alarms      []BridgeAlarm
	// Compiles run and refused since the component started.
	CompileCount      uint64
	CompileErrorCount uint64
	// Whether a start's catch-up waits for the client's follow.
	CatchUpWaiting bool
	// §16.8's reach receipts (bridge_reach.go): the flows the device role reported that were noted to the record, and
	// those whose event or note was refused.
	ReachNotedCount   uint64
	ReachRefusedCount uint64
}

// The bridge component (the file's comment).
type BridgeComponent struct {
	args     *BridgeComponentArgs
	settings *BridgeComponentSettings
	clock    Clock
	log      Logger

	ctx    context.Context
	cancel context.CancelFunc
	// closed when run returns
	done chan struct{}

	// work run hands its goroutine: a device role, a catch-up's request
	requests chan func()
	// Local selection changes share the compile's normal coalescing and rate limit.
	modelExitsChanged chan time.Time
	// The model exits as last read, and the read that runs (readModelExits), run's own.
	modelExitIds     []Id
	modelExitsReads  chan bridgeModelExitsRead
	modelExitsRuns   bool
	modelExitsWanted bool
	modelExitsDone   sync.WaitGroup
	// the zones and published names SetNameZones gave, nil for args' own; read under stateLock, wanted by nameZonesChanged
	nameZones        *BridgeNameZones
	nameZonesChanged chan time.Time
	// rules whose key came late are judged, at the pin the last compile had
	rulesJudged chan time.Time
	// moves when the entry callback adds to pending
	tip          *MonitorValue[uint64]
	removeEntry  func()
	removeJudged func()
	bindings     *BridgeBindingCache
	bindingsWake chan struct{}
	// closed when fetchBindings returns
	bindingsDone chan struct{}
	// whether the watch over the shares served runs, the binding fetcher's alone, and the watch itself
	sharesWatched bool
	shareWatch    sync.WaitGroup
	// the rows of the shares this host serves, which the fetcher keeps and a compile reads (BridgeCompileLocal.ShareTables)
	shareTables *BridgeShareTableView
	// The Community reach worker and cache, when the daemon provides island pairing.
	paired *bridgeComponentPaired
	// run's own: the local policy the last compile read and whether it held that state's detail; whether the wanted
	// compile waits for the detail, and until when, zero before a base left one waiting
	compiledLocal *AclLocalPolicy
	compiledWhole bool
	detailWaiting bool
	detailUntil   time.Time

	stateLock sync.Mutex
	// the entries the callback read on the follower's goroutine, oldest first, which run takes
	pending []*BridgeConfigEntry
	// what run owns, read by Status and SignWindowDelegation under stateLock
	sink     BridgeStateSink
	compiled *BridgeCompiled
	// whether the state in force has this device serve others (bridgeStateServes)
	serves        bool
	compileCount  uint64
	compileErrors uint64
	// generations whose provider serves, which overlap while one ends
	servingCount   int
	catchUpWaiting bool
	// the generation's api and store, for the binding fetcher; nil before the first Attach
	api   *SidecarApi
	store SidecarStore
	// the newest generation, and whether its gate started
	generation      *SidecarEnv
	generationGated bool
	parts           *bridgeProviderParts
	// whether the binding cache was read from a generation's store
	bindingsLoaded bool

	// owned by run alone
	compileWanted   bool
	compileWantedAt time.Time
	compileLastAt   time.Time
	compileRetry    time.Duration
	compileRetryAt  time.Time
	// the newest position whose denials the sink was handed
	revokedThrough uint64
	// the block the last compile held, the next one's PreviousBlock, and the record it came from (QD-1205)
	block       *bridge.BridgeBlock
	blockRecord []byte
	// the alarms the last compile raised, so a repeat is not raised again
	raisedAlarms []BridgeAlarm

	// the device role's reach events, noted to the record (bridge_reach.go); its own lock
	reach bridgeComponentReach
	// the clients and the links' targets the device role refused, which the binding fetcher looks up
	// (bridge_refused_client.go); its own lock
	refusedClients bridgeComponentRefusedClients
	// the share signers the newest compiled head carries, and the generations signed with (bridge_share_signer.go);
	// its own lock
	shares bridgeComponentShares
	// FriendsAndFamily on each generation's dispatcher while a share this host serves stands (bridge_share.go); its own
	// lock and goroutine
	shareMode *bridgeShareMode
}

var _ SidecarComponent = (*BridgeComponent)(nil)
var _ SidecarActiveComponent = (*BridgeComponent)(nil)

// A component over args, its goroutines started, following the config at once. args.Config is required.
func NewBridgeComponent(ctx context.Context, args *BridgeComponentArgs) (*BridgeComponent, error) {
	if args == nil || args.Config == nil {
		return nil, errors.New("bridge component: no config")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultBridgeComponentSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &BridgeComponent{
		args:              args,
		settings:          settings,
		clock:             clock,
		log:               loggerOrDefault(args.Log),
		ctx:               cancelCtx,
		cancel:            cancel,
		done:              make(chan struct{}),
		requests:          make(chan func()),
		modelExitsChanged: make(chan time.Time, 1),
		modelExitsReads:   make(chan bridgeModelExitsRead, 1),
		nameZonesChanged:  make(chan time.Time, 1),
		rulesJudged:       make(chan time.Time, 1),
		tip:               NewMonitorValue[uint64](0),
		bindings:          NewBridgeBindingCache(settings.BindingRetainTimeout, settings.BindingMaxCount),
		bindingsWake:      make(chan struct{}, 1),
		bindingsDone:      make(chan struct{}),
		compileRetry:      settings.CompileRetryInterval,
		parts:             args.parts,
	}
	if self.parts == nil {
		self.parts = defaultBridgeProviderParts(settings)
	}
	self.shareMode = newBridgeShareMode(cancelCtx, args.NetworkId, clock, self.log)
	var shareRows BridgeShareRowSource = &bridgeComponentShareRows{component: self}
	if args.ShareRows != nil {
		shareRows = args.ShareRows
	}
	self.shareTables, _ = NewBridgeShareTableView(shareRows, settings.ShareTables)
	// on the follower's goroutine, which keeps the entry first: it reads the entry there and never blocks
	self.removeEntry = args.Config.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		log := args.Config.Log()
		if log == nil {
			return
		}
		read := bridgeConfigEntryOf(log, entry.Pin.GetVersion())
		if entry.PastHold {
			read = &BridgeConfigEntry{N: entry.Pin.GetVersion(), Denials: bridgeEffectDenials(entry.Effects), Pure: true, PastHold: true}
		}
		if read == nil {
			return
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.pending = append(self.pending, read)
		}()
		self.tip.Update(func(n uint64) uint64 { return max(n, read.N) })
	})
	// a compile that found such a rule waiting for its key left it out, and no entry tells of its verdict
	self.removeJudged = args.Config.AddBridgeJudgedCallback(func() {
		select {
		case self.rulesJudged <- self.clock.Now():
		default:
		}
	})
	if state := args.Config.KeptState(); state != nil {
		// never past what the callbacks have yet to tell of, whose entries would then wake nothing
		self.tip.Update(func(n uint64) uint64 { return max(n, state.Pin().GetVersion()) })
	}
	if args.Pairing != nil {
		self.paired = self.startPairedReach()
		go self.publishPairedRefusals()
	}
	go self.run()
	go self.fetchBindings()
	return self, nil
}

// "bridge".
func (self *BridgeComponent) Name() string {
	return "bridge"
}

// Whether the bridge is on, which keeps the daemon from idling out and its keychain open (§5.8, §5.9): under the state in
// force this device holds a map or serves a subnet, an exit or a share. A device role alone is not on, since a daemon gives
// each network it follows one for the compile (QD-1478); what it carries over the role itself, ur tun or a forward, it
// tells beside (DaemonSettings.Busy).
func (self *BridgeComponent) Active() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sink != nil && self.serves
}

// Whether state has its device serve others: a map it holds, or a subnet, an exit or a share it serves. Rules that do not
// parse serve nothing.
func bridgeStateServes(state *bridge.BridgeState) bool {
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		return false
	}
	return 0 < len(rules.GetMaps())+len(rules.GetServed())+len(rules.GetShares())
}

// Sets the device role the component feeds, cli/'s adapter of device.Bridge for ur tun, once. Before its first state the
// role is anchored as pending (§18.6): it denies every private destination and exit until a compile verifies. A role
// set while a generation runs starts that generation's gate.
func (self *BridgeComponent) SetDeviceRole(sink BridgeStateSink) error {
	if sink == nil {
		return errors.New("bridge component: no device role")
	}
	if _, ok := sink.(bridgePairedReachSink); self.paired != nil && !ok {
		return errors.New("bridge component: the device role cannot limit unverified paired reach")
	}
	var startErr error
	err := self.onRun(func() {
		// the role's compile is wanted from before Status shows the role set or the role shows its anchor
		setAt := self.clock.Now()
		var generation *SidecarEnv
		set := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.sink != nil {
				return false
			}
			self.sink = sink
			if self.generation != nil && !self.generationGated && self.generation.Ctx.Err() == nil {
				self.generationGated = true
				generation = self.generation
			}
			return true
		}()
		if !set {
			startErr = errors.New("bridge component: a device role is set already")
			return
		}
		self.revokedThrough = sink.Decision().StatePin.GetVersion()
		self.holdPairedReach(sink)
		// the compile wanted below anchors a role that did not take it now
		_ = self.anchor(sink)
		self.followReach(sink)
		self.followRefusedClients(sink)
		self.wantCompileAt(setAt)
		if generation != nil {
			startErr = self.startGate(generation, sink)
		}
	})
	if err != nil {
		return err
	}
	return startErr
}

// Anchors a legacy role as pending at the config's genesis. A role that did not take the anchor refuses every state as
// legacy until one does.
func (self *BridgeComponent) anchor(sink BridgeStateSink) error {
	if sink.Decision().State != BridgeSinkLegacy {
		return nil
	}
	state := self.args.Config.KeptState()
	identity := self.identity()
	if state == nil || identity == nil {
		return nil
	}
	err := sink.SetPending(CompileBridgePending(state, identity))
	if err != nil {
		self.log.Warningf("[bridge]%s the device role refused its anchor: %v", self.args.NetworkId, err)
	}
	return err
}

// This sidecar's identity, nil before one.
func (self *BridgeComponent) identity() *SidecarIdentity {
	if self.args.Identity != nil {
		return self.args.Identity()
	}
	return nil
}

// Runs work on run's goroutine and waits for it, or fails once the component is closed.
func (self *BridgeComponent) onRun(work func()) error {
	done := make(chan struct{})
	select {
	case self.requests <- func() {
		defer close(done)
		work()
	}:
	case <-self.ctx.Done():
		return ErrBridgeComponentClosed
	}
	select {
	case <-done:
		return nil
	case <-self.ctx.Done():
		return ErrBridgeComponentClosed
	}
}

// Starts one client generation's part (12.2.5's gate). The device role holds prior paired reach before the new
// generation starts. The NAT takes the hook, then the generation catches up asynchronously before serving.
// Everything Attach starts ends with env.Ctx. A generation without a device role waits for SetDeviceRole.
func (self *BridgeComponent) Attach(env *SidecarEnv) error {
	var sink BridgeStateSink
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		sink = self.sink
		self.generation = env
		self.generationGated = sink != nil
		if env.SidecarApi != nil {
			self.api = env.SidecarApi
		}
		if env.Store != nil {
			self.store = env.Store
		}
	}()
	if self.paired != nil {
		self.paired.invalidate(self.clock.Now())
		self.holdPairedReach(sink)
	}
	// the generation's dispatcher provides FriendsAndFamily while a share this host serves stands (bridge_share.go)
	self.shareMode.attach(env.Ctx, env.Subprotocol)
	self.loadBindings(env)
	if self.args.OnAttach != nil {
		self.args.OnAttach(env)
	}
	if sink == nil {
		return nil
	}
	return self.startGate(env, sink)
}

// The gate of one generation: its NAT now, with sink's hook in its settings; on a goroutine the catch-up, then the
// provider, which serves until the generation or the component ends. Returns at once.
func (self *BridgeComponent) startGate(env *SidecarEnv, sink BridgeStateSink) error {
	gate, err := newBridgeProviderGate(env, sink.EgressHook(), self.settings, self.parts)
	if err != nil {
		return err
	}
	go func() {
		defer gate.close()
		if err := self.catchUp(env.Ctx); err != nil {
			return
		}
		testHookBarrier("bridge_component.provide.before", self.args.NetworkId.String())
		if err := gate.serve(self.compiledBlocks()); err != nil {
			self.log.Warningf("[bridge]%s no provider on this generation: %v", self.args.NetworkId, err)
			return
		}
		self.addServing(1)
		defer self.addServing(-1)
		select {
		case <-env.Ctx.Done():
		case <-self.ctx.Done():
		}
	}()
	return nil
}

// The overlay blocks of the compile in force, which a generation's provider judges public unicast (bridge_provider.go):
// none before a compile holds a block.
func (self *BridgeComponent) compiledBlocks() []netip.Prefix {
	var block *bridge.BridgeBlock
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.compiled != nil {
			block = self.compiled.Block
		}
	}()
	return bridgeBlockPrefixes(block, self.clock.Now().UnixMilli())
}

// Counts a generation's provider in or out.
func (self *BridgeComponent) addServing(delta int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.servingCount += delta
}

// 12.2.5's step 3: replays every entry above the sink's state pin with its denials, waiting for the client's follow
// where its store lagged the posture's pin, then compiles at the tip the client kept where one can run. Returns once
// caught up, or with ctx's error. A log that stopped, as one that refuses a recovery until it is reversed, answers each
// wait at once: it is asked again at CompileRetryInterval. No catch_up_waiting is raised once ctx has ended, its timer
// taken as ctx ended included, and an ended ctx asks the clock for nothing.
func (self *BridgeComponent) catchUp(ctx context.Context) error {
	alarmed := false
	waitStart := self.clock.Now()
	for waits := 0; ; waits += 1 {
		lagging := uint64(0)
		err := self.onRun(func() {
			sink := self.currentSink()
			if sink == nil {
				return
			}
			decision := sink.Decision()
			state := self.args.Config.KeptState()
			if state == nil || state.Pin().GetVersion() < decision.Pin.GetVersion() {
				lagging = decision.Pin.GetVersion()
				return
			}
			// every entry above the state in force, its denials again: a judged denial held only in memory before a
			// restart is held again before the provider
			self.revokedThrough = min(self.revokedThrough, decision.StatePin.GetVersion())
			tip := state.Pin().GetVersion()
			self.handEntries(append(self.args.Config.BridgeEntries(self.revokedThrough+1, tip), bridgeHeldEntries(self.args.Config.Log(), tip)...))
			self.compileNow()
		})
		if err != nil {
			return err
		}
		if lagging == 0 {
			self.setCatchUpWaiting(false)
			return nil
		}
		self.setCatchUpWaiting(true)
		waitCtx, cancel := context.WithCancel(ctx)
		reached := make(chan error, 1)
		waited := 0 < waits
		go func() {
			_, err := self.args.Config.WaitFor(waitCtx, lagging)
			if (err != nil || waited) && waitCtx.Err() == nil {
				select {
				case <-self.clock.After(self.settings.CompileRetryInterval):
				case <-waitCtx.Done():
				}
			}
			reached <- err
		}()
		var alarmAfter <-chan time.Time
		if !alarmed && ctx.Err() == nil {
			// for the alarm's time itself, so a move of the clock as the wait is set cannot leave it late (QD-1425)
			alarmAfter = ClockAfterAt(self.clock, waitStart.Add(self.settings.CatchUpAlarmTimeout))
		}
		select {
		case err := <-reached:
			cancel()
			if err != nil && ctx.Err() != nil {
				return ctx.Err()
			}
		case <-alarmAfter:
			// select takes any of its ready cases at random: the alarm's timer taken as ctx ended raises nothing
			if err := ctx.Err(); err != nil {
				cancel()
				return err
			}
			alarmed = true
			self.emitAlarm(BridgeAlarm{Reason: SidecarBridgeAlarmCatchUpWaiting, N: lagging,
				Detail: "the config's follow lags the device role's pin; no provider until it catches up"})
			select {
			case err := <-reached:
				cancel()
				if err != nil && ctx.Err() != nil {
					return ctx.Err()
				}
			case <-ctx.Done():
				cancel()
				return ctx.Err()
			}
		case <-ctx.Done():
			cancel()
			return ctx.Err()
		}
	}
}

// Whether a catch-up waits.
func (self *BridgeComponent) setCatchUpWaiting(waiting bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.catchUpWaiting = waiting
}

// The device role, nil before one.
func (self *BridgeComponent) currentSink() BridgeStateSink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sink
}

// Ends the component and removes its config and storage callbacks. The device role is the caller's. Close joins the
// binding fetcher and paired reach worker after canceling their work with the component's context.
func (self *BridgeComponent) Close() {
	self.cancel()
	if self.removeEntry != nil {
		self.removeEntry()
	}
	if self.removeJudged != nil {
		self.removeJudged()
	}
	<-self.done
	self.modelExitsDone.Wait()
	<-self.shareMode.done
	<-self.bindingsDone
	self.shareWatch.Wait()
	if self.paired != nil {
		self.paired.removeEvent()
		<-self.paired.done
		<-self.paired.fenceDone
	}
	self.stopReach()
	self.stopRefusedClients()
}

// The component's state.
func (self *BridgeComponent) Status() BridgeComponentStatus {
	var sink BridgeStateSink
	status := func() BridgeComponentStatus {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		sink = self.sink
		status := BridgeComponentStatus{
			DeviceRole:        self.sink != nil,
			Serving:           0 < self.servingCount,
			CompileCount:      self.compileCount,
			CompileErrorCount: self.compileErrors,
			CatchUpWaiting:    self.catchUpWaiting,
		}
		if self.compiled != nil && self.compiled.State != nil {
			status.CompiledPin = proto.Clone(self.compiled.State.GetAuth()).(*bridge.AuthPin)
			status.Digest = self.compiled.Digest
			status.Waits = slices.Clone(self.compiled.Waits)
			status.Alarms = slices.Clone(self.compiled.Alarms)
		}
		return status
	}()
	if sink != nil {
		status.Decision = sink.Decision()
	}
	status.ReachNotedCount, status.ReachRefusedCount = self.reachCounts()
	return status
}

// The newest compile handed to the sink, nil before one. The caller must not change it.
func (self *BridgeComponent) Compiled() *BridgeCompiled {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.compiled
}

// The loop that owns every call into the sink (the file's comment). No turn starts once the component has closed, a
// compile's timer or a tip taken as it closed included, so the sink is handed no entry and no compile past the end.
func (self *BridgeComponent) run() {
	defer close(self.done)
	var pairedChanged <-chan time.Time
	if self.paired != nil {
		pairedChanged = self.paired.changed
	}
	var detailChanged <-chan struct{}
	// select takes any of its ready cases at random: a case taken as the component closed reads as the end
	for self.ctx.Err() == nil {
		_, tipChanged := self.tip.Get()
		detailChanged = self.takeDetail(detailChanged)
		var reads []*BridgeConfigEntry
		keptThrough := uint64(0)
		if state := self.args.Config.KeptState(); state != nil {
			keptThrough = state.Pin().GetVersion()
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			// those between a recovery this device refused and its reversal, which no store keeps, wait for the reversal's,
			// whose callback wakes this loop again
			count := 0
			for count < len(self.pending) && self.pending[count].N <= keptThrough {
				count += 1
			}
			reads, self.pending = self.pending[:count:count], self.pending[count:]
			// with no device role the catch-up at SetDeviceRole reads the log instead
			if self.sink == nil {
				reads = nil
			}
		}()
		if 0 < len(reads) {
			self.handEntries(reads)
		}
		if self.ctx.Err() != nil {
			// a component that closed as the entries went asks the clock for nothing
			return
		}
		var compileAt <-chan time.Time
		if self.compileWanted {
			due := self.compileDueAt()
			if !due.After(self.clock.Now()) {
				if !self.detailWaits() {
					self.compileNow()
				}
				continue
			}
			compileAt = ClockAfterAt(self.clock, due)
		}
		select {
		case <-self.ctx.Done():
		case work := <-self.requests:
			work()
		case <-tipChanged:
		case <-detailChanged:
			// the next turn takes it
		case at := <-self.modelExitsChanged:
			self.readModelExits()
			self.wantCompileAt(at)
		case read := <-self.modelExitsReads:
			self.takeModelExits(read)
		case at := <-self.nameZonesChanged:
			self.wantCompileAt(at)
		case at := <-self.rulesJudged:
			self.wantCompileAt(at)
		case at := <-pairedChanged:
			self.holdPairedReach(self.currentSink())
			self.wantCompileAt(at)
		case <-compileAt:
		}
	}
}

// Takes the zones the private names answer under and the labels the network's zone publishes in place of args', and
// wants a compile where they differ from the ones held (Sidecar.FollowBridgeNameZones). Nil is ignored.
func (self *BridgeComponent) SetNameZones(names *BridgeNameZones) {
	if self == nil || names == nil {
		return
	}
	at := self.clock.Now()
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if names.equal(self.nameZones) {
			return false
		}
		self.nameZones = &BridgeNameZones{Zones: slices.Clone(names.Zones), PublishedNames: slices.Clone(names.PublishedNames)}
		return true
	}()
	if !changed {
		return
	}
	select {
	case self.nameZonesChanged <- at:
	default:
	}
}

// The zones and published names a compile takes: the ones SetNameZones gave, else args'.
func (self *BridgeComponent) heldNameZones() *BridgeNameZones {
	held := func() *BridgeNameZones {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.nameZones
	}()
	if held != nil {
		return held
	}
	held = &BridgeNameZones{}
	if self.args.NameZones != nil {
		held.Zones = self.args.NameZones()
	}
	if self.args.PublishedNames != nil {
		held.PublishedNames = self.args.PublishedNames()
	}
	return held
}

// Request a fresh read of the person's selections. A write or an unavailable
// named target can signal while the bridge is already compiling.
func (self *BridgeComponent) RefreshModelExits() {
	if self == nil || self.args.ModelExitIds == nil {
		return
	}
	select {
	case self.modelExitsChanged <- self.clock.Now():
	default:
	}
}

// A read of the model exits, and the clock before anybody could see its end (wantCompileAt).
type bridgeModelExitsRead struct {
	ids []Id
	at  time.Time
}

// Reads the model exits beside run: they are the person's, kept in their vault, and neither an entry nor a compile waits
// for a store that doesn't answer. One read at a time, and one more where another was wanted meanwhile. On run's goroutine.
func (self *BridgeComponent) readModelExits() {
	if self.args.ModelExitIds == nil {
		return
	}
	if self.modelExitsRuns {
		self.modelExitsWanted = true
		return
	}
	self.modelExitsRuns = true
	self.modelExitsDone.Go(func() {
		ctx, cancel := context.WithTimeout(self.ctx, self.settings.BindingFetchTimeout)
		defer cancel()
		ids := self.args.ModelExitIds(ctx)
		self.modelExitsReads <- bridgeModelExitsRead{ids: ids, at: self.clock.Now()}
	})
}

// Takes a read's end: other exits than the last compile had want another. On run's goroutine.
func (self *BridgeComponent) takeModelExits(read bridgeModelExitsRead) {
	self.modelExitsRuns = false
	if !slices.Equal(read.ids, self.modelExitIds) {
		self.modelExitIds = read.ids
		self.wantCompileAt(read.at)
	}
	if self.modelExitsWanted {
		self.modelExitsWanted = false
		self.readModelExits()
	}
}

// Requests a compile that reads the name zones again: the network's label landed, or its alias changed, after the last
// one read them. A nil component, and one its host hands no zones, wants none.
func (self *BridgeComponent) RefreshNameZones() {
	if self == nil || self.args.NameZones == nil {
		return
	}
	select {
	case self.nameZonesChanged <- self.clock.Now():
	default:
	}
}

// Marks a compile wanted from at, coalescing with one already wanted. at is a reading of the clock taken before
// anything that caused the want could be seen (the file's comment): whoever saw it may move a test's clock next, and a
// reading taken after that move would put the compile CompileDelay past the move rather than past the want. On run's
// goroutine.
func (self *BridgeComponent) wantCompileAt(at time.Time) {
	if !self.compileWanted {
		self.compileWanted = true
		self.compileWantedAt = at
	}
}

// Wants a compile where another local policy came since before was taken, which is what the last turn had of this, and
// answers what closes as the next one comes. The last turn may have read the policy just as this one was put in its
// place, to compile with it or to wait for this one, and such a turn selects nothing: so what closed meanwhile is looked
// at here. On run's goroutine.
func (self *BridgeComponent) takeDetail(before <-chan struct{}) <-chan struct{} {
	if self.args.AclLocal == nil || self.args.AclLocalChanged == nil {
		return nil
	}
	// taken before the policy is read, here and by the turn's compile, so one that comes meanwhile is the next turn's
	changed := self.args.AclLocalChanged()
	select {
	case <-before:
		if local := self.args.AclLocal(); local != nil && local != self.compiledLocal {
			self.detailWaiting = false
			self.wantCompileAt(self.clock.Now())
		}
	default:
	}
	return changed
}

// Whether the wanted compile waits for the detail of the newest state's rules: their ports and prefixes, which this
// device reads after the base that carries the rules is in force. A compile without them drops every row that needs
// one, and so ended the flows of each rule a save left alone. The state in force stays meanwhile, for DetailTimeout at
// most, and a denial is still handed at once. A device whose last compile had no detail either, as one that holds no
// config key, waits for none. On run's goroutine.
func (self *BridgeComponent) detailWaits() bool {
	state := self.args.Config.KeptState()
	if state == nil || self.args.AclLocal == nil || self.args.AclLocalChanged == nil || !self.compiledWhole {
		return false
	}
	if bridgeDetailHeld(state, self.args.AclLocal()) {
		self.detailUntil = time.Time{}
		return false
	}
	now := self.clock.Now()
	if self.detailUntil.IsZero() {
		self.detailUntil = now.Add(self.settings.DetailTimeout)
	}
	self.detailWaiting = now.Before(self.detailUntil)
	return self.detailWaiting
}

// Whether local holds the ports and prefixes of every rule of state's base that a bridge compiles, true with no
// document, whose rules every device holds. A state whose rows do not build waits for nothing.
func bridgeDetailHeld(state *ConfigState, local *AclLocalPolicy) bool {
	acl, err := state.Acl()
	return err != nil || !acl.HasDocument() || acl.reachDetailHeld(local)
}

// When the wanted compile may start: CompileDelay after it was wanted, CompileMinInterval after the last one started,
// and no sooner than a retry's wait or the wait for the rules' detail. On run's goroutine.
func (self *BridgeComponent) compileDueAt() time.Time {
	due := self.compileWantedAt.Add(self.settings.CompileDelay)
	if self.detailWaiting {
		due = laterTime(due, self.detailUntil)
	}
	due = laterTime(due, self.compileLastAt.Add(self.settings.CompileMinInterval))
	return laterTime(due, self.compileRetryAt)
}

// Hands the sink entries read from the log, oldest first: those above the newest it holds with ApplyDeltas, then each
// denial of every entry above the newest whose denials it was handed, at the entry's own position, never 0. A gap
// below the first read is filled from the log first. An entry past a hold hands its denials and moves no position: once
// a release reads on there, the log hands every entry up to it too. The compile an entry wants is wanted from a reading
// taken before the sink is handed any of them. On run's goroutine.
func (self *BridgeComponent) handEntries(reads []*BridgeConfigEntry) {
	sink := self.currentSink()
	if sink == nil || len(reads) == 0 {
		return
	}
	// the sink shows a delta's pin before ApplyDeltas returns, and a denial before Revoke does (wantCompileAt)
	at := self.clock.Now()
	decision := sink.Decision()
	held := max(decision.Pin.GetVersion(), self.revokedThrough)
	if held+1 < reads[0].N {
		reads = append(self.args.Config.BridgeEntries(held+1, reads[0].N-1), reads...)
	}
	entries := [][]byte{}
	for _, read := range reads {
		if read.EntryBytes != nil && decision.Pin.GetVersion() < read.N && read.N == decision.Pin.GetVersion()+uint64(len(entries))+1 {
			entries = append(entries, read.EntryBytes)
		}
	}
	if decision.State == BridgeSinkEnforcing && 0 < len(entries) {
		run := &BridgeStateLog{Entries: entries, OpenRows: self.openRows()}
		if err := sink.ApplyDeltas(run); err != nil {
			self.log.Warningf("[bridge]%s the device role refused entries from %d: %v", self.args.NetworkId, decision.Pin.GetVersion()+1, err)
		}
	}
	for _, read := range reads {
		if read.N <= self.revokedThrough && !read.PastHold {
			continue
		}
		for _, denial := range read.Denials {
			testHookBarrier("bridge_component.revoke.before", self.args.NetworkId.String())
			if err := sink.Revoke(denial.Type, denial.Id, read.N); err != nil {
				self.log.Warningf("[bridge]%s the device role refused the denial at %d: %v", self.args.NetworkId, read.N, err)
				// one it cannot hold beside its state, as one past its bound, holds by the next state alone
				self.wantCompileAt(at)
			}
			if denial.Type == bridge.SignedType_SIGNED_GRANT_REVOKE {
				// a served share whose grant this revokes stands no more, before any compile drops it
				self.shareMode.revoke(denial.Id)
			}
		}
		if read.PastHold {
			continue
		}
		if !read.Pure || slices.ContainsFunc(read.Denials, func(denial BridgeDenial) bool { return bridgeStatementRemoves(denial.Type) }) {
			self.wantCompileAt(at)
		}
		self.revokedThrough = read.N
	}
	if decision.State == BridgeSinkEnforcing && sink.Decision().State == BridgeSinkPending {
		// it verified a denial past what it holds between states, and so waits for a state at or past that one
		self.wantCompileAt(at)
	}
}

// The entry at n read from log, with the denials it carried as the judge decided them (its own statement, the one a
// proposal's last cosign completed, or a tick's activations); nil for one the log does not keep. A withdrawal to
// drain is no denial here: the compile drains it (§17.8's disposition). On the log's follower goroutine, or under its
// follow lock.
func bridgeConfigEntryOf(log *ConfigLog, n uint64) *BridgeConfigEntry {
	kept := log.keptEntry(n)
	if kept == nil {
		return nil
	}
	return bridgeConfigEntryFrom(kept)
}

// The entry kept is, as bridgeConfigEntryOf reads it. An entry of a log its client stands on never changes.
func bridgeConfigEntryFrom(kept *configKeptEntry) *BridgeConfigEntry {
	read := &BridgeConfigEntry{N: kept.n, EntryBytes: bytes.Clone(kept.entryBytes)}
	statements := []*configStatement{}
	switch kept.entry.GetKind() {
	case bridge.AuthEntryKindStatement:
		switch statement := kept.statement; {
		case statement == nil || !kept.verdict.Accepted() || statement.proposed != nil:
			// nothing took effect, or a proposal that waits for its cosigns
		case statement.completes != nil:
			statements = append(statements, statement.completes)
		default:
			statements = append(statements, statement)
		}
	case bridge.AuthEntryKindTick:
		for _, activation := range kept.activations {
			statements = append(statements, activation.statement)
		}
	}
	read.Pure = 0 < len(statements)
	for _, statement := range statements {
		denial, ok := bridgeStatementDenial(statement.signedType, statement.bodyBytes)
		if !ok {
			read.Pure = false
			continue
		}
		read.Denials = append(read.Denials, denial)
	}
	return read
}

// The denials among an entry's effects.
func bridgeEffectDenials(effects []*SidecarAuthorityEffect) []BridgeDenial {
	denials := []BridgeDenial{}
	for _, effect := range effects {
		if denial, ok := bridgeStatementDenial(effect.Type, effect.Body); ok {
			denials = append(denials, denial)
		}
	}
	return denials
}

// The people and devices removed past a hold that log was kept with or stopped at (config_held.go), as entries past its
// tip that bring their denials alone. None for a nil log.
func bridgeHeldEntries(log *ConfigLog, tip uint64) []*BridgeConfigEntry {
	if log == nil {
		return nil
	}
	held := log.held.Load()
	if held == nil {
		return nil
	}
	entries := []*BridgeConfigEntry{}
	for _, removal := range held.removals {
		if removal.N <= tip {
			continue
		}
		if len(entries) == 0 || entries[len(entries)-1].N != removal.N {
			entries = append(entries, &BridgeConfigEntry{N: removal.N, Pure: true, PastHold: true})
		}
		entry := entries[len(entries)-1]
		entry.Denials = append(entry.Denials, bridgeEffectDenials(configHeldEffects([]configHeldRemoval{removal}))...)
	}
	return entries
}

// The entries a ConfigClient keeps in [from, through], each with its denials (BridgeConfigSource). It waits for no
// follow: the bridges of a device that starts while the log's holder answers nothing hold what the log denied, and serve,
// from what this device kept.
func (self *ConfigClient) BridgeEntries(from uint64, through uint64) []*BridgeConfigEntry {
	log := self.configLog.Load()
	reads := []*BridgeConfigEntry{}
	if log == nil {
		return reads
	}
	through = min(through, log.Pin().GetVersion())
	for _, kept := range log.keptEntries() {
		if from <= kept.n && kept.n <= through {
			reads = append(reads, bridgeConfigEntryFrom(kept))
		}
	}
	return reads
}

// The denial a statement is, false for one that is none: a SidecarRevoke, a MemberRevoke, a Suspend, a GrantRevoke, or
// a BridgeWithdraw that resets.
func bridgeStatementDenial(signedType bridge.SignedType, body []byte) (BridgeDenial, bool) {
	var id []byte
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		statement := &bridge.SidecarRevoke{}
		if proto.Unmarshal(body, statement) != nil {
			return BridgeDenial{}, false
		}
		id = statement.GetSidecarId()
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		statement := &bridge.MemberRevoke{}
		if proto.Unmarshal(body, statement) != nil {
			return BridgeDenial{}, false
		}
		id = statement.GetMemberId()
	case bridge.SignedType_SIGNED_SUSPEND:
		statement := &bridge.Suspend{}
		if proto.Unmarshal(body, statement) != nil {
			return BridgeDenial{}, false
		}
		id = statement.GetSubject()
	case bridge.SignedType_SIGNED_GRANT_REVOKE:
		statement := &bridge.GrantRevoke{}
		if proto.Unmarshal(body, statement) != nil {
			return BridgeDenial{}, false
		}
		id = statement.GetGrantId()
	case bridge.SignedType_SIGNED_BRIDGE_WITHDRAW:
		statement := &bridge.BridgeWithdraw{}
		if proto.Unmarshal(body, statement) != nil || statement.GetMode() != bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_RESET {
			return BridgeDenial{}, false
		}
		id = statement.GetRuleId()
	default:
		return BridgeDenial{}, false
	}
	if len(id) == 0 {
		return BridgeDenial{}, false
	}
	return BridgeDenial{Type: signedType, Id: bytes.Clone(id)}, true
}

// Streams a base's rows for the sink's verification, nil without a rows source.
func (self *BridgeComponent) openRows() func(rowsSha256 []byte) (io.ReadCloser, error) {
	if self.args.Rows == nil {
		return nil
	}
	return func(rowsSha256 []byte) (io.ReadCloser, error) {
		data, err := self.args.Rows.Rows(self.args.NetworkId, rowsSha256)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bytes.NewReader(data)), nil
	}
}

// Compiles at the newest state the client kept and hands the sink that (12.2.5's Compile). An error changes nothing but
// an alarm, and retries at the next interval, from a reading taken before the error was first shown: its alarms raised
// or its failure counted (wantCompileAt), so a retry waits from the failure. On run's goroutine.
func (self *BridgeComponent) compileNow() {
	self.compileWanted = false
	self.detailWaiting = false
	self.compileLastAt = self.clock.Now()
	// what follows the compile is dated by a reading taken once, just before its outcome is first shown
	var outcomeAt time.Time
	markOutcome := func() {
		if outcomeAt.IsZero() {
			outcomeAt = self.clock.Now()
		}
	}
	sink := self.currentSink()
	pairedRevision, pairedFenceHeld := self.holdPairedReach(sink)
	state := self.args.Config.KeptState()
	identity := self.identity()
	if sink == nil || state == nil || identity == nil || self.args.Heads == nil {
		return
	}
	base := state.Base()
	if base == nil {
		return
	}
	self.readModelExits()
	anchorErr := self.anchor(sink)
	err := func() error {
		ctx, cancel := context.WithTimeout(self.ctx, self.settings.BindingFetchTimeout)
		defer cancel()
		head, err := self.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		if err != nil {
			return err
		}
		var aclLocal *AclLocalPolicy
		if self.args.AclLocal != nil {
			aclLocal = self.args.AclLocal()
		}
		view, err := NewBridgeConfigView(state, head, aclLocal, self.args.RepoKeyAt, self.settings.Ledger)
		if err != nil {
			return err
		}
		names := self.heldNameZones()
		local := &BridgeCompileLocal{
			SidecarId:           identity.SidecarId,
			Bindings:            self.bindings.Snapshot(),
			PreviousBlock:       self.block,
			PreviousBlockRecord: self.blockRecord,
			NameZones:           names.Zones,
			PublishedNames:      names.PublishedNames,
			ShareTables:         self.shareTables.Rows(),
			Settings:            self.settings.Compile,

			AnswerServedRoutes: self.args.ServedRoutes != nil,
			// a daemon's egress leaves by the compute block's exits under exits (QD-1478)
			LinkComputeExits: true,
			DedicatedHarness: bridgeSupportsDedicatedHarness(sink),
			ModelExitIds:     self.modelExitIds,
		}
		if self.args.DaemonListeners != nil {
			local.DaemonListeners = self.args.DaemonListeners()
		}
		if self.args.ListenersNetworkAck != nil {
			local.ListenersNetworkAck = self.args.ListenersNetworkAck(ctx)
		}
		self.pairedCompileLocal(state, local)
		compiled, err := CompileBridgeState(view, local, self.settings.Ledger)
		markOutcome()
		if compiled != nil {
			self.raiseAlarms(compiled.Alarms)
		}
		if err != nil {
			return err
		}
		run := &BridgeStateLog{OpenRows: self.openRows()}
		for _, read := range self.args.Config.BridgeEntries(base.GetVersion(), state.Pin().GetVersion()) {
			run.Entries = append(run.Entries, read.EntryBytes)
		}
		if self.paired != nil && !self.paired.beginInstall(pairedRevision, state) {
			self.holdPairedReach(sink)
			self.wantCompileAt(outcomeAt)
			return nil
		}
		setErr := sink.SetState(compiled.State, run)
		if setErr != nil {
			// the posture drops a state below the one in force whole, and refuses one it cannot verify
			self.log.Warningf("[bridge]%s the device role refused the state at %d: %v", self.args.NetworkId, state.Pin().GetVersion(), setErr)
		}
		// nothing else hands the role this state again while the network's log stands still
		notKept := setErr != nil && (errors.Is(setErr, ErrBridgeStateNotKept) || errors.Is(anchorErr, ErrBridgeStateNotKept))
		accepted := setErr == nil && proto.Equal(sink.Decision().StatePin, compiled.State.GetAuth())
		if accepted && self.args.ServedRoutes != nil {
			self.args.ServedRoutes(compiled.ServedRoutes)
		}
		if self.paired != nil {
			current := pairedRevision == self.paired.revision()
			if accepted {
				current = self.paired.installed(pairedRevision, sink.(bridgePairedReachSink))
			}
			if !current {
				self.holdPairedReach(sink)
				self.wantCompileAt(outcomeAt)
				return nil
			}
			if !accepted && pairedFenceHeld {
				if setErr != nil {
					return setErr
				}
				return fmt.Errorf("%w: the role did not take the paired reach compile", ErrBridgeCompileRefused)
			}
		}
		self.block, self.blockRecord = compiled.Block, compiled.BlockRecord
		self.compiledLocal, self.compiledWhole, self.detailUntil = aclLocal, bridgeDetailHeld(state, aclLocal), time.Time{}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.compiled = compiled
			self.compileCount += 1
			if accepted {
				self.serves = bridgeStateServes(compiled.State)
			}
		}()
		if accepted {
			// FriendsAndFamily while a share the state in force serves stands (bridge_share.go): a state the role
			// dropped or refused leaves the hold on the state it keeps
			self.shareMode.serve(compiled.State)
		}
		// a share whose signer changed has its links' window clients signed again (§17.9's resign row)
		if changed := self.shares.setHead(head); 0 < len(changed) {
			self.ResignShares(changed)
		}
		select {
		case self.bindingsWake <- struct{}{}:
		default:
		}
		if notKept {
			return setErr
		}
		return nil
	}()
	if err != nil {
		// a head or a view that failed shows first as Status counts it; a compile that failed was read before its alarms
		markOutcome()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.compileErrors += 1
		}()
		self.log.Warningf("[bridge]%s the compile at %d did not run: %v", self.args.NetworkId, state.Pin().GetVersion(), err)
		self.compileWanted = true
		self.compileWantedAt = outcomeAt
		self.compileRetryAt = outcomeAt.Add(self.compileRetry)
		self.compileRetry = min(2*self.compileRetry, self.settings.CompileRetryMaxInterval)
		return
	}
	self.compileRetry = self.settings.CompileRetryInterval
	self.compileRetryAt = time.Time{}
}

// Raises each alarm a compile found that the last one did not.
func (self *BridgeComponent) raiseAlarms(alarms []BridgeAlarm) {
	for _, alarm := range alarms {
		if !slices.Contains(self.raisedAlarms, alarm) {
			self.emitAlarm(alarm)
		}
	}
	self.raisedAlarms = slices.Clone(alarms)
}

// Raises bridge_alarm for a part of the bridge the Sidecar does not run itself: a daemon's component, whose Emit this
// is, and §17.4's shared block, which the daemon judges across its networks (BRIDGE-M6-06). sidecarId names the sidecar
// the alarm concerns, nil for none; an alarm never names a prefix, an address or a name (I-13).
func (self *Sidecar) RaiseBridgeAlarm(alarm SidecarBridgeAlarm, sidecarId *Id) error {
	if alarm == "" {
		return fmt.Errorf("%w: bridge_alarm names no reason", ErrSidecarEventInvalid)
	}
	event := SidecarEvent{Kind: SidecarEventBridgeAlarm, BridgeAlarm: alarm}
	if sidecarId != nil {
		id := *sidecarId
		event.SidecarId = &id
	}
	self.emitEvent(event)
	return nil
}

// Raises one bridge_alarm.
func (self *BridgeComponent) emitAlarm(alarm BridgeAlarm) {
	self.log.Warningf("[bridge]%s %s at %d: %s", self.args.NetworkId, alarm.Reason, alarm.N, alarm.Detail)
	if self.args.Emit == nil {
		return
	}
	event := SidecarEvent{Kind: SidecarEventBridgeAlarm, BridgeAlarm: alarm.Reason}
	if alarm.SidecarId != (Id{}) {
		sidecarId := alarm.SidecarId
		event.SidecarId = &sidecarId
	}
	self.args.Emit(event)
}

// Reads the binding cache from the first generation's store that has one, once.
func (self *BridgeComponent) loadBindings(env *SidecarEnv) {
	state := self.args.Config.KeptState()
	if env.Store == nil || state == nil {
		return
	}
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		loaded := self.bindingsLoaded
		self.bindingsLoaded = true
		return !loaded
	}()
	if !first {
		return
	}
	if err := self.bindings.Load(env.Store, self.args.NetworkId, state.IdentityKeyMatches); err != nil {
		self.log.Warningf("[bridge]%s the binding cache did not load: %v", self.args.NetworkId, err)
	}
}

// The binding fetcher: after each compile, and as the first refresh comes, every binding a compile waits for and every
// current one past its refresh, one loaded from the store included, verified and kept, a share link host's under the
// network and key its alias pinned; that of each client or link target the device role refused
// (bridge_refused_client.go); and the rows of the shares a compile waits for, and each ShareTableRefreshInterval those it
// compiled. A refresh is BindingRefreshInterval after api last answered for the binding, that it has none included, so
// passes that come meanwhile do not put it off, and a pass nothing woke does not ask again for one api had none of within
// it: a held binding costs one request a refresh, however many passes there are. A host that follows a share has a pass
// each ShareTableRefreshInterval too, which reads no binding before its refresh: no entry of the log tells that the
// accepting network ended the share. After a pass with a read api did not answer, the next comes at the retry
// (bindingsTimer). A change wants a compile, from the pass's reading of the clock, taken before its first fetch
// (wantCompileAt). Off the compile's path. No pass starts once the component has closed, a wake or a timer taken as it
// closed included, so no binding expires and no cache is saved past the end, and a closed component asks the clock for
// nothing.
func (self *BridgeComponent) fetchBindings() {
	// a share link host's network and pinned key, by its sidecar_id, kept for its refreshes
	shareHosts := map[Id]BridgeCompileWait{}
	sharesRefreshedAt := time.Time{}
	// when api last answered that it has none of a binding a compile waits for, ms since the epoch
	noneMs := map[Id]int64{}
	// when the first binding or the shares' rows are to be read again, zero while no pass has read any
	refreshAt := time.Time{}
	defer close(self.bindingsDone)
	// select takes any of its ready cases at random: a wake or a timer taken as the component closed reads as the end
	for self.ctx.Err() == nil {
		woken := false
		select {
		case <-self.ctx.Done():
		case <-self.bindingsWake:
			woken = true
		case <-self.bindingsTimer(refreshAt):
		}
		if self.ctx.Err() != nil {
			return
		}
		// a pass that can read nothing leaves the next to a whole interval, or to the compile that wakes it
		refreshAt = time.Time{}
		var api *SidecarApi
		var store SidecarStore
		var compiled *BridgeCompiled
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			api, store, compiled = self.api, self.store, self.compiled
		}()
		state := self.args.Config.KeptState()
		if state == nil || compiled == nil {
			continue
		}
		now := self.clock.Now()
		wanted := []Id{}
		for _, wait := range compiled.Waits {
			// the bindings come from the generation's api; the shares' rows from their own source, which may be none's
			if api == nil {
				break
			}
			switch wait.Kind {
			case BridgeCompileWaitBinding:
				wanted = append(wanted, wait.SidecarId)
			case BridgeCompileWaitShareBinding:
				shareHosts[wait.SidecarId] = wait
				wanted = append(wanted, wait.SidecarId)
			}
		}
		if api != nil {
			for _, sidecarId := range self.bindings.Due(now, self.settings.BindingRefreshInterval) {
				if !slices.Contains(wanted, sidecarId) {
					wanted = append(wanted, sidecarId)
				}
			}
		}
		maps.DeleteFunc(noneMs, func(sidecarId Id, _ int64) bool { return !slices.Contains(wanted, sidecarId) })
		if !woken {
			wanted = slices.DeleteFunc(wanted, func(sidecarId Id) bool {
				answeredMs, none := noneMs[sidecarId]
				elapsedMs := now.UnixMilli() - answeredMs
				return none && 0 <= elapsedMs && elapsedMs < self.settings.BindingRefreshInterval.Milliseconds()
			})
		}
		slices.SortFunc(wanted, Id.Cmp)
		// whether api answered for a sidecar, whose time the store keeps, whether a compile's input changed, and whether
		// api left a read unanswered
		read, changed, unanswered := false, false, false
		for _, sidecarId := range wanted {
			binding, err := self.fetchBinding(api, state, shareHosts, sidecarId)
			if err != nil {
				if forwarderBindingRefused(err) {
					if self.bindings.Current(sidecarId) != nil {
						// the current one stands, and is due again from this answer
						self.bindings.Answered(sidecarId, now)
						read = true
					}
					noneMs[sidecarId] = now.UnixMilli()
				} else {
					unanswered = true
				}
				if self.log.V(1).Enabled() {
					self.log.Infof("[bridge]%s no binding for %s: %v", self.args.NetworkId, sidecarId, err)
				}
				continue
			}
			read = true
			delete(noneMs, sidecarId)
			changed = self.bindings.Record(binding, now) || changed
		}
		if api != nil {
			refusedRead, refusedChanged := self.fetchRefusedClients(api, state, shareHosts, unanswered, now)
			read, changed = refusedRead || read, refusedChanged || changed
			refreshAt = self.bindings.RefreshAt(self.settings.BindingRefreshInterval)
			for _, answeredMs := range noneMs {
				refreshAt = bridgeBindingEarlierRefresh(refreshAt, answeredMs, self.settings.BindingRefreshInterval)
			}
		}
		changed = self.bindings.Expire(now) || changed
		changed = self.refreshShareTables(compiled, now, &sharesRefreshedAt) || changed
		self.watchShares(compiled)
		// not at a whole ms, as a binding's is: the pass at this time finds the interval past
		sharesRefreshAt := sharesRefreshedAt.Add(self.settings.ShareTableRefreshInterval)
		if bridgeFollowsShares(compiled) && (refreshAt.IsZero() || sharesRefreshAt.Before(refreshAt)) {
			refreshAt = sharesRefreshAt
		}
		if store != nil && (read || changed) {
			if err := self.bindings.Save(store); err != nil {
				self.log.Warningf("[bridge]%s the binding cache was not kept: %v", self.args.NetworkId, err)
			}
		}
		if !changed {
			continue
		}
		// from the pass's reading: api saw its fetches, and the store shows the cache saved, before this
		self.onRun(func() { self.wantCompileAt(now) })
	}
}

// A sidecar's current binding as api answers it now, verified under the identity key the config admits, or for a share
// link's host, by shareHosts, under the network and key its alias pinned. On the binding fetcher's goroutine.
func (self *BridgeComponent) fetchBinding(api *SidecarApi, state *ConfigState, shareHosts map[Id]BridgeCompileWait, sidecarId Id) (*BridgeBinding, error) {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.BindingFetchTimeout)
	defer cancel()
	record, err := api.GetIdentity(ctx, sidecarId, 0)
	if err != nil {
		return nil, err
	}
	networkId := self.args.NetworkId
	identityKey, err := state.findIdentityKey(sidecarId)
	if err != nil {
		// no source of the key answered, which says nothing of the binding: no answer, and never one that does not verify
		return nil, err
	}
	if host, ok := shareHosts[sidecarId]; ok && len(identityKey) == 0 {
		// a share link's host, a sidecar of the sharing network, under the key the alias pinned (QD-077)
		networkId, identityKey = host.NetworkId, []byte(host.IdentityPublicKey)
	}
	return VerifyBridgeBinding(record.Binding, networkId, sidecarId, identityKey)
}

// The rows of the shares a compile waits for, and each ShareTableRefreshInterval those it compiled, fetched into the
// table view; whether a row changed, which wants a compile. A failed fetch keeps the row held and is logged by count.
func (self *BridgeComponent) refreshShareTables(compiled *BridgeCompiled, now time.Time, refreshedAt *time.Time) bool {
	shareIds := []Id{}
	for _, wait := range compiled.Waits {
		if wait.Kind == BridgeCompileWaitShareTable {
			shareIds = append(shareIds, wait.ShareId)
		}
	}
	if self.settings.ShareTableRefreshInterval <= now.Sub(*refreshedAt) {
		for _, key := range compiled.State.GetShareKeys() {
			if shareId, err := IdFromBytes(key.GetShareId()); err == nil {
				shareIds = append(shareIds, shareId)
			}
		}
		*refreshedAt = now
	}
	if len(shareIds) == 0 {
		return false
	}
	slices.SortFunc(shareIds, Id.Cmp)
	shareIds = slices.Compact(shareIds)
	before := map[Id]*BridgeShareRow{}
	for _, shareId := range shareIds {
		before[shareId] = self.shareTables.Row(shareId)
	}
	if err := self.shareTables.Refresh(self.ctx, shareIds); err != nil && self.ctx.Err() == nil {
		self.log.Warningf("[bridge]%s %d share rows were not fetched: %v", self.args.NetworkId, len(shareIds), err)
	}
	changed := false
	for _, shareId := range shareIds {
		changed = changed || !bridgeShareRowEqual(before[shareId], self.shareTables.Row(shareId))
	}
	return changed
}

// Whether a compile compiled a share or waits for one's row: a host that serves none has no row to fetch again.
func bridgeFollowsShares(compiled *BridgeCompiled) bool {
	return len(compiled.State.GetShareKeys()) != 0 ||
		slices.ContainsFunc(compiled.Waits, func(wait BridgeCompileWait) bool { return wait.Kind == BridgeCompileWaitShareTable })
}

// Whether two rows are one: both none, or the same share at the same tables, versions and status.
func bridgeShareRowEqual(a *BridgeShareRow, b *BridgeShareRow) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ShareId == b.ShareId && a.SharingNetworkId == b.SharingNetworkId && a.AcceptingNetworkId == b.AcceptingNetworkId &&
		bytes.Equal(a.TargetTable, b.TargetTable) && a.TargetTableVersion == b.TargetTableVersion &&
		bytes.Equal(a.AliasTable, b.AliasTable) && a.AliasTableVersion == b.AliasTableVersion && a.AcceptStatus == b.AcceptStatus
}

// The share rows through the generation's api: an error before the first Attach.
type bridgeComponentShareRows struct {
	component *BridgeComponent
}

// BridgeShareRowSource.
func (self *bridgeComponentShareRows) GetBridgeShare(ctx context.Context, shareId Id) (*BridgeShareRow, error) {
	api := func() *SidecarApi {
		self.component.stateLock.Lock()
		defer self.component.stateLock.Unlock()
		return self.component.api
	}()
	if api == nil {
		return nil, errors.New("bridge component: no api yet")
	}
	return api.GetBridgeShare(ctx, shareId)
}

// What the component holds, for a log line: never a prefix, an address or a name.
func (self *BridgeComponent) String() string {
	return fmt.Sprintf("bridge(%s)", self.args.NetworkId)
}
