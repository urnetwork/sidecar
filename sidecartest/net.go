// T2's world in one process (§22.4): one clock, one fault queue, one barrier driver, the actors of a
// schedule, and a ServiceHost, fake unless a test gives another. net_connect.go adds connect clients on
// an in-process exchange. A Net is built per test and closed at its end, and Close joins every connect
// client the Net ran (QD-1224), so none returns pool buffers into the next test's window: whatever does
// not join within NetSettings.ClientCloseTimeout is reported, failing the test unless the test takes it.
//
// T3 is the same Net with NetSettings.Engines, NetSettings.Platform and NetSettings.Sidecars set: server's
// sidecart3 hosts the engines on its real stores, the connect clients on its exchange, and the sidecars on
// its api and exchange (net_sidecars.go), so fault's rules, which build every Net from NetSettings, run a T3
// row as they run a T2 one.
//
// NewNet installs the process-wide hooks under sidecar_testhooks, so two Nets cannot be open at once,
// and tests using one are not parallel. Methods are safe for concurrent use.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

type NetSettings struct {
	// Where the injected clock starts.
	ClockStart time.Time
	Barriers   *BarrierDriverSettings
	// The fakes behind the default host.
	Host *FakeHostSettings
	// The origins and issuer settings shared by hosted devices and service engines. Nil takes the fixture defaults.
	Api *FakeApiSettings
	// The exchange's seed for packet loss, so a lossy link repeats.
	LinkSeed int64
	// How long, in real time, NetClient.Send and the exchange give a connect client to take a frame.
	SendTimeout time.Duration
	// How long, in real time, AddSubprotocolSidecars waits for each sidecar's dispatcher to attach: 30 s, only a
	// failure's bound.
	SubprotocolAttachTimeout time.Duration
	// How long, in real time, AddSidecar and a restart wait for a sidecar to come Online: 30 s. Every such wait is on a
	// monitor, so this only stops a broken test from hanging, since connect's own timers are real (X9).
	SidecarOnlineTimeout time.Duration
	// How long, in real time, the Net waits for each connect client it ends to join its workers (Client.CloseAndWait): a
	// client of the exchange's from the exchange's end, a resident's or a platform's from its close, and a sidecar's
	// whole close, its generation's client among it. 30 s, only a failure's bound: a join that ends takes milliseconds,
	// and one that passes it leaves the client's goroutines running, which CloseFailed reports. Zero or negative bounds
	// nothing, so a join waits however long it takes.
	ClientCloseTimeout time.Duration
	// Takes what the Net or a fixture of its ended that did not join within ClientCloseTimeout, its goroutines still
	// running: every one at the end of Close, joined, and one after Close at once. Nil panics with it there, once
	// everything else has ended and the hooks are off, so the test fails rather than passing with them left behind.
	CloseFailed func(err error)
	// The bytes the goroutine dump in CloseFailed's panic first takes, doubled until the dump fits: 1 MiB, more than a
	// test process's goroutines usually fill. Non-positive starts at one byte.
	CloseDumpByteCount int
	// Builds the host engines run on, once the clock, fault queue, barriers and fakes exist: nil keeps
	// the fakes' (T2). Server's T3 (sidecart3) gives one on its real stores, wrapped so the Net's fault
	// plans reach them, with what closes it at the Net's end, after the engines close. An error panics
	// in NewNet, since a Net with no host has nothing to run its engines on.
	Engines func(ctx context.Context, net *Net) (host *sidecar.ServiceHost, closeHost func(), err error)
	// Builds the platform this Net's connect clients run on in place of the fake contract issuer and
	// ControlId sink (net_platform.go), at the first client: nil keeps those (T2). Server's T3
	// (sidecart3) gives server's exchange. The Net closes it at its end, after the clients it opened.
	Platform func(ctx context.Context, net *Net) (NetPlatform, error)
	// Builds the tier this Net's sidecars run on in place of the FakeApi and the exchange's fake platform
	// (net_sidecars.go), at the first sidecar or auth key: nil keeps those (T2). Server's T3 (sidecart3) gives
	// server's api and exchange, a T3World network bound to this Net. The Net closes it at its end, after the
	// sidecars it started and before its engines and host.
	Sidecars func(ctx context.Context, net *Net) (NetSidecarTier, error)
	// Why this Net's connect clients may not run on the fake contract issuer and ControlId sink, empty
	// when they may. T3 sets it, so a T3 run whose row reached them, as a sidecar on the FakeApi does,
	// fails rather than passing on T2's platform (Q-TEST-1).
	RefusePlatformFakes string
	// What the oracle reads Postgres through (fault's StoreView): server's, which T3 (sidecart3) sets. Nil on
	// T2, which has no Postgres.
	Postgres PostgresReader
	// The api a schedule's authorization log runs on (AdmissionTier): nil is a FakeApi on this Net's host (T2);
	// server's T3 gives its real sequencer over the Net's first metadata cluster, with ConfigLogSettings saying what
	// it does not do.
	ConfigLogApi      AdmissionApiFactory
	ConfigLogSettings *AdmissionSuiteSettings
}

// Read access to a tier's Postgres for an oracle: one query's rows, each its columns' values. Read-only by
// contract.
type PostgresReader interface {
	Rows(ctx context.Context, query string, args ...any) ([][]any, error)
}

func DefaultNetSettings() *NetSettings {
	return &NetSettings{
		ClockStart:               DefaultClockStart(),
		Barriers:                 DefaultBarrierDriverSettings(),
		Host:                     DefaultFakeHostSettings(),
		LinkSeed:                 1,
		SendTimeout:              Scaled(30 * time.Second),
		SubprotocolAttachTimeout: Scaled(30 * time.Second),
		SidecarOnlineTimeout:     Scaled(30 * time.Second),
		ClientCloseTimeout:       Scaled(30 * time.Second),
		CloseDumpByteCount:       1024 * 1024,
	}
}

// Builds a process's memory, on the instance named, from durable state alone: what AddProcess runs
// first and Restart runs again. ctx ends with the process.
type ProcessBuilder func(ctx context.Context, instance string) (any, error)

// A process's clusters' fake drive counters (§19.6's counters row, FS-61).
type DriveCounters struct {
	ClusterId string
	Drives    []*DriveCounter
}

// One metadata drive, as /sys/block/<dev>/stat gives it.
type DriveCounter struct {
	DriveId string
	// Field 7.
	SectorsWritten uint64
	// Field 5.
	WritesCompleted uint64
	// The governor skips a drive under heal (§19.6).
	Healing bool
}

type Net struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *NetSettings
	clock    *FakeClock
	faults   *FaultQueue
	barriers *BarrierDriver
	actors   *ActorTable
	capture  *PrivacyCapture
	// what each actor held, as testHookSecret gave it (fault's StoreView opens with these)
	secrets *HeldSecrets

	fakes *FakeHost
	blobs *BlobRecorder
	// the head cache's requests on every host AddEngines gave, beside blobs (head_cache_history.go)
	headCache   *HeadCacheRecorder
	removeHooks func()
	// what NetSettings.Engines gave to close its host, nil for the fakes'
	closeHost func()

	stateLock     sync.Mutex
	host          *sidecar.ServiceHost
	builders      map[string]ProcessBuilder
	processes     map[string]any
	engines       map[string]sidecar.Engine
	driveCounters map[string]*DriveCounters

	exchange *netExchange

	// the api AddSidecar enrolls through and the network it enrolls in, made at first use (core_enroll.go), and
	// every sidecar started, which Close ends
	api              *FakeApi
	defaultNetworkId sidecar.Id
	testSidecars     []*TestSidecar
	// the signing keys the Net's apis find by hash (fake_api_config.go), made at first use
	configSigningKeys *sidecar.SigningKeyStore
	// NetSettings.Sidecars' tier, built at first use (net_sidecars.go)
	sidecars netSidecars

	// what the world's searches are judged against (search_oracle.go), made at first use
	searchLedger *SearchLedger
	searchOracle *SearchOracle

	// the hint state residents and the api's long-poll read (push_net.go), made at first use
	pushLock  sync.Mutex
	pushPlane *netPush

	// the networks of sidecars with HeadCheck attached (headcheck_net.go), which FI-10's oracle reads
	headCheckNets []*HeadCheckNet

	// the requesting daemons' approval worlds (approval_suite.go), which FI-7's oracle reads
	approvalWorlds []*ApprovalWorld

	// what SetAdmissionTier put in place of api's log (§22.8's tier rule), nil for api's
	admissionTier func(tier *AdmissionTier) error

	// each holder's store (Net.Store), made at first use
	stores map[*TestSidecar]*LocalStore

	// what ended past ClientCloseTimeout, for Close to report at its end (closeFailed), and whether it has, after
	// which closeFailed reports at once
	closeFailures       []error
	closeFailedReported bool

	// what Close undoes of the process's own state (atClose), the last first
	undos []func()
}

// A fresh world. settings may be nil for the defaults. The caller closes it. Under sidecar_testhooks
// this installs the hooks, and a second open Net is a test bug that panics here.
func NewNet(ctx context.Context, settings *NetSettings) *Net {
	if settings == nil {
		settings = DefaultNetSettings()
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	clock := NewFakeClock(settings.ClockStart)
	faults := NewFaultQueue()
	barriers := NewBarrierDriver(settings.Barriers)
	self := &Net{
		ctx:           cancelCtx,
		cancel:        cancel,
		settings:      settings,
		clock:         clock,
		faults:        faults,
		barriers:      barriers,
		actors:        NewActorTable(clock, barriers),
		capture:       NewPrivacyCapture(),
		secrets:       NewHeldSecrets(),
		builders:      map[string]ProcessBuilder{},
		processes:     map[string]any{},
		engines:       map[string]sidecar.Engine{},
		driveCounters: map[string]*DriveCounters{},
	}
	self.headCache = NewHeadCacheRecorder(clock, self.BlobHistoryCount)
	self.fakes = NewFakeHost(cancelCtx, clock, faults, barriers, settings.Host)
	self.AddEngines(self.fakes.ServiceHost())
	if settings.Engines != nil {
		host, closeHost, err := settings.Engines(cancelCtx, self)
		if err != nil {
			self.fakes.Redis.Close()
			cancel()
			panic(fmt.Errorf("the Net's engines have no host: %w", err))
		}
		self.AddEngines(host)
		self.closeHost = closeHost
	}
	self.exchange = newNetExchange(cancelCtx, self)
	self.capture.AddSource(self.fakes.privacyItems)
	self.capture.AddSource(processEnvironmentItems)
	if HooksLinked {
		remove, err := InstallTestHooks(func(kind string, secret []byte) {
			self.capture.AddSecret(kind, secret)
			self.secrets.Add(barriers.CurrentActor(), kind, secret)
		}, barriers.Hit)
		if err != nil {
			panic(err)
		}
		self.removeHooks = remove
	}
	return self
}

// Ends everything: sidecars and engines close, held and parked goroutines leave, every connect client the Net ran
// joins its workers, and the hooks come off, so nothing the Net ran is running when this returns. Whatever did not join
// within ClientCloseTimeout is reported last (NetSettings.CloseFailed).
func (self *Net) Close() {
	self.closeTestSidecars()
	self.closeSidecarTier()
	var engines []sidecar.Engine
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		engines = slices.Collect(maps.Values(self.engines))
		clear(self.engines)
	}()
	for _, engine := range engines {
		// a process a crash point killed, with no Kill step after it (a schedule that ended there), stops at its
		// first fake call as a dead actor does: it closes on a goroutine of its own, so its end is not the caller's
		done := make(chan struct{})
		go func() {
			defer close(done)
			engine.Close()
		}()
		<-done
	}
	if self.closeHost != nil {
		self.closeHost()
		self.closeHost = nil
	}
	// held and parked goroutines leave before the exchange joins its clients, so no client's callback waits at a
	// barrier for a release that would only come after the join's bound
	self.barriers.Close()
	self.exchange.close()
	self.closePush()
	self.fakes.Redis.Close()
	self.cancel()
	var undos []func()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		undos, self.undos = self.undos, nil
	}()
	for _, undo := range slices.Backward(undos) {
		undo()
	}
	if self.removeHooks != nil {
		self.removeHooks()
		self.removeHooks = nil
	}
	self.reportCloseFailures()
}

// Has Close run undo, once everything of the Net has ended: what a world of the Net changed in the process, for a
// schedule that failed before the step that ends its world.
func (self *Net) atClose(undo func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.undos = append(self.undos, undo)
}

// A context for one join, ending at NetSettings.ClientCloseTimeout, or never where that is not positive. Not the Net's
// own, which a test's end cancels before Close runs.
func (self *Net) clientCloseContext() (context.Context, context.CancelFunc) {
	if timeout := self.settings.ClientCloseTimeout; 0 < timeout {
		return context.WithTimeout(context.Background(), timeout)
	}
	return context.WithCancel(context.Background())
}

// How a Sidecar's close that stands gets the time it waits for (Net.CloseSidecar): the real time after which the clock
// goes on, and by how much it moves each interval of real time, five times as fast as time.
const (
	closeStandTimeout = 2 * time.Second
	closePassInterval = 20 * time.Millisecond
	closePassStep     = 100 * time.Millisecond
)

// Closes running and waits for it within NetSettings.ClientCloseTimeout.
func (self *Net) closeSidecar(running *sidecar.Sidecar) error {
	ctx, cancel := self.clientCloseContext()
	defer cancel()
	return self.CloseSidecar(ctx, running)
}

// CloseAndWait of running, for a test in whose middle a Sidecar stops. What it still tries to send as it closes, what the
// record and its index files owe (RECORD.md 5.3) among it, has a limit on the Net's clock, which nothing moves while a test
// waits here: once the close has taken closeStandTimeout, time goes on, closePassStep each closePassInterval, until it ends.
func (self *Net) CloseSidecar(ctx context.Context, running *sidecar.Sidecar) error {
	ended, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for wait := closeStandTimeout; ; wait = closePassInterval {
			select {
			case <-ended:
				return
			case <-time.After(wait):
				self.clock.Advance(closePassStep)
			}
		}
	}()
	err := running.CloseAndWait(ctx)
	close(ended)
	<-stopped
	return err
}

// Closes client and waits for its workers within NetSettings.ClientCloseTimeout, reporting one still running past it
// (closeFailed). Never call it from one of client's own callbacks, whose return the join waits for (connect's
// CODESTYLE, goroutine lifecycle): such a caller hands it to another goroutine.
func (self *Net) joinClient(name string, client *connect.Client) {
	ctx, cancel := self.clientCloseContext()
	defer cancel()
	if err := client.CloseAndWait(ctx); err != nil {
		self.closeFailed(fmt.Errorf("client %s did not join within %s: %w", name, self.settings.ClientCloseTimeout, err))
	}
}

// Takes what a close of the Net's, or of a fixture on it, left running past ClientCloseTimeout: Close reports it at its
// end, and once Close has reported, it is reported at once.
func (self *Net) closeFailed(err error) {
	reported := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.closeFailedReported {
			self.closeFailures = append(self.closeFailures, err)
		}
		return self.closeFailedReported
	}()
	if reported {
		self.reportCloseFailure(err)
	}
}

// Reports every failure closeFailed took, joined, and has later ones reported at once.
func (self *Net) reportCloseFailures() {
	var failures []error
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		failures = self.closeFailures
		self.closeFailures = nil
		self.closeFailedReported = true
	}()
	if 0 < len(failures) {
		self.reportCloseFailure(errors.Join(failures...))
	}
}

// Hands err to NetSettings.CloseFailed, or panics with it and connect's goroutines still running where that is nil.
func (self *Net) reportCloseFailure(err error) {
	if self.settings.CloseFailed != nil {
		self.settings.CloseFailed(err)
		return
	}
	stacks := connectGoroutineStacks(self.settings.CloseDumpByteCount)
	panic(fmt.Errorf("the Net's close left work running: %w\nconnect's goroutines still running:\n%s", err, stacks))
}

// The stack of every goroutine running connect's code, blank-line separated as runtime.Stack gives them, from a dump
// whose buffer starts at dumpByteCount.
func connectGoroutineStacks(dumpByteCount int) string {
	stacks := []string{}
	for _, stack := range goroutineStacks(dumpByteCount) {
		if strings.Contains(stack, connectFramePrefix) {
			stacks = append(stacks, stack)
		}
	}
	return strings.Join(stacks, "\n\n")
}

// What a frame of connect's code starts with in runtime.Stack's text.
const connectFramePrefix = "github.com/urnetwork/connect."

// Every goroutine's stack, as runtime.Stack gives it, one apiece, the caller's first, from a buffer that starts at
// dumpByteCount and doubles until the dump fits. Stops the world while it copies.
func goroutineStacks(dumpByteCount int) []string {
	dump := make([]byte, max(dumpByteCount, 1))
	for {
		if n := runtime.Stack(dump, true); n < len(dump) {
			return strings.Split(string(dump[:n]), "\n\n")
		}
		// a full buffer is a cut dump
		dump = make([]byte, 2*len(dump))
	}
}

func (self *Net) Context() context.Context {
	return self.ctx
}

func (self *Net) Clock() *FakeClock {
	return self.clock
}

func (self *Net) Faults() *FaultQueue {
	return self.faults
}

func (self *Net) Barriers() *BarrierDriver {
	return self.barriers
}

func (self *Net) Actors() *ActorTable {
	return self.actors
}

// What each actor held, as testHookSecret gave it: empty without sidecar_testhooks.
func (self *Net) HeldSecrets() *HeldSecrets {
	return self.secrets
}

// The tier's Postgres for an oracle, or nil on T2.
func (self *Net) Postgres() PostgresReader {
	return self.settings.Postgres
}

// The fakes by their types. On T3 these exist and nothing talks to them.
func (self *Net) Fakes() *FakeHost {
	return self.fakes
}

// Where engines run on: fakes on T2, server's stores on T3 (§22.4). Blobs goes through a recorder, so
// FI-30 reads every request either way, and Redis through one that keeps evs's head cache's requests beside them,
// which FI-27 reads (QD-1146); a real host's stores are real.
func (self *Net) AddEngines(host *sidecar.ServiceHost) {
	hostCopy := *host
	blobs := NewBlobRecorder(host.Blobs, self.clock, nil)
	hostCopy.Blobs = blobs
	hostCopy.Redis = self.headCache.Wrap(host.Redis)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.host = &hostCopy
	self.blobs = blobs
}

// The host engines take, as AddEngines last set it.
func (self *Net) Host() *sidecar.ServiceHost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.host
}

// Every store request so far, across clusters.
func (self *Net) BlobHistory() []*BlobHistoryEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.blobs.History()
}

// How many store requests BlobHistory holds now, without copying them: a request at this index or later comes after
// this call.
func (self *Net) BlobHistoryCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.blobs.Count()
}

// Every request of evs's head cache so far, across the hosts AddEngines gave, in call order (head_cache_history.go).
func (self *Net) HeadCacheHistory() []*HeadCacheHistoryEntry {
	return self.headCache.History()
}

// How many requests HeadCacheHistory holds now, without copying them: a request at this index or later comes after
// this call.
func (self *Net) HeadCacheHistoryCount() int {
	return self.headCache.Count()
}

// Starts a process under name, and keeps builder for its Restart. Returns its memory.
func (self *Net) AddProcess(name string, builder ProcessBuilder) (any, error) {
	actor := self.actors.Actor(self.ctx, name)
	process, err := builder(actor.Context(), name)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.builders[name] = builder
	self.processes[name] = process
	return process, nil
}

// Starts an engine under name on Host(). Kill drops it with no Drain or Close, as a dead process's
// memory goes; Close closes what is alive.
func (self *Net) AddEngine(name string, build func(ctx context.Context, host *sidecar.ServiceHost) (sidecar.Engine, error)) (sidecar.Engine, error) {
	process, err := self.AddProcess(name, func(ctx context.Context, instance string) (any, error) {
		engine, err := build(ctx, self.Host())
		if err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.engines[instance] = engine
		return engine, nil
	})
	if err != nil {
		return nil, err
	}
	return process.(sidecar.Engine), nil
}

// What a running process built, or nil.
func (self *Net) Process(name string) any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.processes[name]
}

// Kills an actor: its context ends, its memory goes, and any goroutine of it held at a barrier or
// reaching one stays parked until the end of the test (§22.8's Kill).
func (self *Net) Kill(name string) error {
	actor := self.actors.Lookup(name)
	if actor == nil {
		return fmt.Errorf("no actor %q to kill", name)
	}
	actor.Kill()
	self.barriers.AbandonHeld(name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.processes, name)
	delete(self.engines, name)
	return nil
}

// Rebuilds a killed process on instance from durable state alone (§22.8's Restart): instance may be
// the old name or a new host's, such as evs2 for evs1. An actor with no builder restarts with empty
// memory, which suits an Action whose state is all in its stores.
func (self *Net) Restart(name string, instance string) error {
	var builder ProcessBuilder
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		builder = self.builders[name]
	}()
	actor := self.actors.Actor(self.ctx, instance)
	if builder == nil {
		return nil
	}
	process, err := builder(actor.Context(), instance)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.builders[instance] = builder
	self.processes[instance] = process
	return nil
}

// Sets what a metadata cluster's drives report (FS-61).
func (self *Net) SetDriveCounters(counters *DriveCounters) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.driveCounters[counters.ClusterId] = counters
}

// What a cluster's drives report, or nil.
func (self *Net) DriveCounters(clusterId string) *DriveCounters {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.driveCounters[clusterId]
}

// The store holder's storage service holds (§22.4; owner decision 816): its island or the network store, a directory of
// its own, store-<network_id>, on a disk of its own that shares the Net's clock and fault queue. Made at the first ask
// and the same store after; the storage service opens it as the holder's process (LocalStore.Open).
func (self *Net) Store(holder *TestSidecar) *LocalStore {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stores == nil {
		self.stores = map[*TestSidecar]*LocalStore{}
	}
	store, ok := self.stores[holder]
	if !ok {
		store = NewLocalStore(NewFakeFs(self.faults, nil), "store-"+holder.NetworkId().String(), self.clock)
		self.stores[holder] = store
	}
	return store
}
