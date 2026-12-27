//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §5.8's idle rule (CORE-M2-09): an auto-spawned daemon idles out unless a component serves or its device stands as
// an indexer, asked of each component and of the verified state, never a list of names; a unit-run daemon never idles
// out; and the device's designations retire by its own IndexerSet{retire}.

// A component that serves while active is set: mail, as far as the idle rule can tell.
type testActiveComponent struct {
	name   string
	active atomic.Bool
}

func (self *testActiveComponent) Name() string {
	return self.name
}

func (self *testActiveComponent) Attach(env *SidecarEnv) error {
	return nil
}

func (self *testActiveComponent) Close() {}

func (self *testActiveComponent) Active() bool {
	return self.active.Load()
}

// An act authority that also stands devices as indexers.
type testIndexerAuthority struct {
	*testActAuthority
	designations map[Id][]SidecarIndexerDesignation
}

func (self *testIndexerAuthority) IndexerDesignations(sidecarId Id) []SidecarIndexerDesignation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]SidecarIndexerDesignation{}, self.designations[sidecarId]...)
}

// An auto-spawned daemon on a clock the test moves, hosting one running Sidecar with components.
func startIdleTestDaemon(t *testing.T, autoSpawned bool, components ...SidecarComponent) (*testDaemon, *tokenTestClock, *Sidecar, *testEnrollment) {
	t.Helper()
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.AutoSpawned = autoSpawned
		settings.Clock = clock
	})
	instance, enrollment := newTestEnrolledInstance(t)
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()), components...)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State != SidecarStateLocked })
	if err := started.daemon.AddSidecar(enrollment.networkId, sidecar); err != nil {
		t.Fatal(err)
	}
	return started, clock, sidecar, enrollment
}

// A component that serves, mail here, keeps an idle auto-spawned daemon up, and once it stops the daemon may go.
func TestIdleExitBlockedByMail(t *testing.T) {
	mail := &testActiveComponent{name: "mail"}
	mail.active.Store(true)
	started, clock, _, _ := startIdleTestDaemon(t, true, mail, &testActiveComponent{name: "evs"})
	if started.daemon.ShouldIdleExit() {
		t.Fatal("exits before its idle time")
	}
	if with := started.daemon.busyWith(); with != "mail" {
		t.Errorf("the daemon is busy with %q, not mail", with)
	}
	clock.Advance(11 * time.Minute)
	if started.daemon.ShouldIdleExit() {
		t.Fatal("idles out while mail serves")
	}
	mail.active.Store(false)
	if !started.daemon.ShouldIdleExit() {
		t.Fatal("stays up with nothing serving")
	}
}

// The keychain of a daemon's instance locks ten minutes after the last request on a local socket (owner decision 284),
// though the daemon's own work read it a minute ago, and not while the daemon is busy. The next request opens it again by
// the key store, except the one that brings a pass and one that reads no keychain, and except where the person locked it.
func TestKeychainLocksWithNoLocalRequest(t *testing.T) {
	instance, instanceClock, opened := autoLockInstance(t)
	clock := newTokenTestClock()
	clock.now = instanceClock.now()
	advance := func(by time.Duration) {
		instanceClock.advance(by)
		clock.Advance(by)
	}
	busy, log := atomic.Bool{}, &testLineLogger{}
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock, settings.Log = clock, log
		settings.Busy = busy.Load
		calledFrom("ur", "bash")(settings)
	})
	for _, name := range []string{"synthetic.read", "synthetic.unlock", "synthetic.apart"} {
		if err := started.daemon.RegisterMethod(&DaemonMethod{Name: name, KeepsLocks: name == "synthetic.apart", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			state, _ := instance.State()
			return string(state), nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
	started.daemon.ServeKeychain(instance, "synthetic.unlock")
	client := dialTestDaemon(t, started, DaemonModeControl)
	requireAnswer := func(when string, method string, want SidecarInstanceState) {
		t.Helper()
		state := ""
		if err := client.Call(t.Context(), method, nil, false, &state); err != nil || state != string(want) {
			t.Fatalf("%s %s finds the keychain %q, not %q: %v", when, method, state, want, err)
		}
	}

	advance(4 * time.Minute)
	requireAnswer("after four minutes", "synthetic.read", SidecarInstanceOpen)
	advance(6 * time.Minute)
	fireTimer(instanceClock)
	if remaining := awaitTimer(t, instanceClock); remaining != 4*time.Minute {
		t.Errorf("six minutes after a request the lock waits %v", remaining)
	}
	advance(3 * time.Minute)
	if _, err := opened.secrets("identity").Get("seed"); err != nil {
		t.Fatal(err)
	}
	advance(1 * time.Minute)
	fireTimer(instanceClock)
	awaitState(t, instance, SidecarInstanceLocked)
	requireAnswer("once it locked itself", "synthetic.unlock", SidecarInstanceLocked)
	requireAnswer("once it locked itself", "synthetic.apart", SidecarInstanceLocked)
	requireAnswer("once it locked itself", "synthetic.read", SidecarInstanceOpen)
	awaitTimer(t, instanceClock)

	busy.Store(true)
	advance(10 * time.Minute)
	fireTimer(instanceClock)
	if remaining := awaitTimer(t, instanceClock); remaining != 10*time.Minute {
		t.Errorf("a busy daemon's lock waits %v", remaining)
	}
	requireState(t, instance, SidecarInstanceOpen)
	advance(10 * time.Minute)
	fireTimer(instanceClock)
	awaitTimer(t, instanceClock)
	if told := strings.Count(log.text(), "no auto-lock while the daemon is busy: local service"); told != 1 {
		t.Errorf("a busy daemon said %d times what keeps its keychain open", told)
	}
	busy.Store(false)
	fireTimer(instanceClock)
	awaitState(t, instance, SidecarInstanceLocked)

	requireAnswer("once it locked itself again", "synthetic.read", SidecarInstanceOpen)
	instance.Lock()
	requireAnswer("once the person locked it", "synthetic.read", SidecarInstanceLocked)
}

// Waits for the run loop to arm its next timer, and answers it. Fails, naming what should have held the lock off, where the
// keychain locked instead.
func awaitHeldOpen(t *testing.T, instance *SidecarInstance, clock *testClock, holder string) time.Duration {
	t.Helper()
	for {
		state, changed := instance.State()
		if state == SidecarInstanceLocked {
			t.Fatalf("the keychain locked itself under %s", holder)
		}
		select {
		case timeout := <-clock.timerArmed:
			return timeout
		case <-changed:
		case <-t.Context().Done():
			t.Fatal("no timer armed")
		}
	}
}

// A request holds the lock off for as long as it is answered, and the idle time runs from its answer: a Long method's, a git
// transfer's and its hook's, silent while they read or seal a long history, and a confirmed cloud create's steps. An open
// mcp session that asks nothing holds nothing off.
func TestKeychainStaysOpenWhileARequestIsAnswered(t *testing.T) {
	instance, instanceClock, _ := autoLockInstance(t)
	clock := newTokenTestClock()
	clock.now = instanceClock.now()
	advance := func(by time.Duration) {
		instanceClock.advance(by)
		clock.Advance(by)
	}
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	daemon := started.daemon
	entered, release := make(chan struct{}, 1), make(chan struct{})
	// before the daemon closes, which waits for its work, also where the test failed under it
	t.Cleanup(func() { close(release) })
	work := func() {
		entered <- struct{}{}
		<-release
	}
	if err := daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.long", Long: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		work()
		return true, nil
	}}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{DaemonModeGit, DaemonModeGitHook} {
		if err := daemon.RegisterMode(mode, func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
			work()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := daemon.RegisterMode(DaemonModeMcp, func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		_, err := io.Copy(io.Discard, stream)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	daemon.ServeKeychain(instance, "")
	dialTestDaemon(t, started, DaemonModeMcp)
	control := dialTestDaemon(t, started, DaemonModeControl)
	awaitTestDaemonSessionCount(t, daemon, 2)
	// begins a session's work, and answers how to wait for its end
	session := func(hello *DaemonHello) func() {
		hello.Version = testDaemonVersion
		client, err := DialDaemon(t.Context(), started.socketPath, hello)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		return func() { awaitTestDaemonSessionCount(t, daemon, 2) }
	}
	for _, c := range []struct {
		name  string
		begin func() func()
	}{
		{name: "a cloud create", begin: func() func() {
			if !daemon.launchCloudCreate(func(context.Context) { work() }) {
				t.Fatal("the daemon took no create")
			}
			return daemon.cloudCreates.Wait
		}},
		{name: "a long method", begin: func() func() {
			answered := make(chan error, 1)
			go func() { answered <- control.Call(t.Context(), "synthetic.long", nil, false, nil) }()
			return func() {
				if err := <-answered; err != nil {
					t.Fatal(err)
				}
			}
		}},
		{name: "a git transfer", begin: func() func() {
			return session(&DaemonHello{Mode: DaemonModeGit, Repo: "k7q2m9/repo", Service: daemonGitUploadPack})
		}},
		{name: "a git hook", begin: func() func() {
			return session(&DaemonHello{Mode: DaemonModeGitHook, Service: daemonGitHookPreReceive})
		}},
	} {
		ended := c.begin()
		<-entered
		advance(11 * time.Minute)
		fireTimer(instanceClock)
		if remaining := awaitHeldOpen(t, instance, instanceClock, c.name); remaining != 10*time.Minute {
			t.Errorf("%s of eleven minutes leaves the lock %v", c.name, remaining)
		}
		release <- struct{}{}
		ended()
		advance(4 * time.Minute)
		fireTimer(instanceClock)
		if remaining := awaitTimer(t, instanceClock); remaining != 6*time.Minute {
			t.Errorf("four minutes after %s the lock waits %v", c.name, remaining)
		}
		advance(6 * time.Minute)
		fireTimer(instanceClock)
		awaitState(t, instance, SidecarInstanceLocked)
		if !instance.Reopen() {
			t.Fatalf("the keychain stays locked after %s", c.name)
		}
		awaitTimer(t, instanceClock)
	}
}

// A device the network stands as an indexer keeps its auto-spawned daemon up, and a retired one does not.
func TestIdleExitBlockedByIndexer(t *testing.T) {
	started, clock, sidecar, enrollment := startIdleTestDaemon(t, true)
	authority := &testIndexerAuthority{testActAuthority: newTestActAuthority(), designations: map[Id][]SidecarIndexerDesignation{
		enrollment.sidecarId: {{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK}},
	}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	clock.Advance(11 * time.Minute)
	if started.daemon.ShouldIdleExit() {
		t.Fatal("an indexer idles out")
	}
	func() {
		authority.stateLock.Lock()
		defer authority.stateLock.Unlock()
		delete(authority.designations, enrollment.sidecarId)
	}()
	if !started.daemon.ShouldIdleExit() {
		t.Fatal("a retired indexer stays up")
	}
}

// A unit-run daemon never idles out, busy or not, and its idle loop arms no wait.
func TestUnitRunNeverIdles(t *testing.T) {
	started, clock, _, _ := startIdleTestDaemon(t, false)
	clock.Advance(24 * time.Hour)
	if started.daemon.ShouldIdleExit() {
		t.Fatal("a unit-run daemon idles out")
	}
	select {
	case <-started.ran:
		t.Fatal("a unit-run daemon exited")
	default:
	}
}

// The device's own IndexerSet{retire} for each designation that stands, in one act; none with no designation, and a
// refusal with no verified state rather than a guess of none.
func TestRetireIndexerSignsEachDesignation(t *testing.T) {
	sidecar, actAuthority, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	authority := &testIndexerAuthority{testActAuthority: actAuthority, designations: map[Id][]SidecarIndexerDesignation{}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	if retired, err := sidecar.RetireIndexer(context.Background()); err != nil || retired != 0 || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("no designation: %d %v", retired, err)
	}
	authority.designations[identity.SidecarId] = []SidecarIndexerDesignation{
		{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK},
		{Scope: protocol.IndexerScope_INDEXER_SCOPE_MEMBER},
	}
	if retired, err := sidecar.RetireIndexer(context.Background()); err != nil || retired != 2 {
		t.Fatalf("retire: %d %v", retired, err)
	}
	posts := deltaApi.postsSoFar()
	if len(posts) != 2 {
		t.Fatalf("%d posts", len(posts))
	}
	for index, post := range posts {
		signed := &bridge.Signed{}
		indexerSet := &protocol.IndexerSet{}
		if err := proto.Unmarshal(post, signed); err != nil || proto.Unmarshal(signed.GetBody(), indexerSet) != nil {
			t.Fatal(err)
		}
		subjectId, _ := IdFromBytes(indexerSet.GetSidecarId())
		if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_INDEXER_SET || subjectId != identity.SidecarId ||
			!indexerSet.GetRetire() || indexerSet.GetScope() != authority.designations[identity.SidecarId][index].Scope {
			t.Errorf("post %d: %+v", index, indexerSet)
		}
	}
	unverified, _, _ := newActTestSidecar(t)
	removeAuthority := unverified.InstallAuthority(nil)
	defer removeAuthority()
	if _, err := unverified.RetireIndexer(context.Background()); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Errorf("no verified state: %v", err)
	}
}

// Auto-lock closes a daemon's keychain behind an app's open session, and its next request opens it again without a
// person. After ur lock none does (§5.9).
func TestARequestOpensAKeychainThatTheIdleTimeClosed(t *testing.T) {
	withoutTestDaemonRules(t)
	sidecar, clock, _, _ := newIdleLockSidecar(t)
	started := startTestDaemon(t, calledFrom("urnetwork", "systemd"))
	networkId := *sidecar.NetworkId()
	if err := started.daemon.AddSidecar(networkId, sidecar); err != nil {
		t.Fatal(err)
	}
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.state", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return string(sidecar.Status().State), nil
	}}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	stateOf := func() SidecarState {
		var state string
		if err := client.Call(context.Background(), "synthetic.state", nil, false, &state); err != nil {
			t.Fatal(err)
		}
		return SidecarState(state)
	}
	awaitIdleLock(t, sidecar, clock)
	if state := stateOf(); state == SidecarStateLocked {
		t.Fatal("the request found it locked")
	}
	sidecar.instance.Lock()
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
	if state := stateOf(); state != SidecarStateLocked {
		t.Fatalf("a request undid ur lock: %s", state)
	}
}

// The daemon's settings where the test's own process, its caller, is named name under parents.
func calledFrom(name string, parents ...string) func(settings *DaemonSettings) {
	table := testProcessTable{}
	pid := os.Getpid()
	// the caller is the process that connected, so its start is this one's (DaemonPeerStands)
	startMillis := int64(1000)
	if own, err := SystemProcessTable().Process(pid); err == nil {
		startMillis = own.Identity.StartMillis
	}
	for i, name := range append([]string{name}, parents...) {
		parentPid := 1
		if i < len(parents) {
			parentPid = math.MaxInt32 - i
		}
		table.add(pid, parentPid, startMillis-int64(i), name)
		pid = parentPid
	}
	return func(settings *DaemonSettings) { settings.Processes = table }
}

// Whatever ur unlock wouldn't open for doesn't open it by asking either: a harness's shell, an agent, a hook, or a
// process that can't be read. The person's own terminal does.
func TestOnlyThePersonsRequestOpensAKeychain(t *testing.T) {
	withoutTestDaemonRules(t)
	for _, test := range []struct {
		name     string
		mode     string
		agent    string
		settings func(settings *DaemonSettings)
		opens    bool
	}{
		{name: "terminal", mode: DaemonModeControl, settings: calledFrom("ur", "bash", "gnome-terminal-"), opens: true},
		{name: "harness", mode: DaemonModeControl, settings: calledFrom("ur", "bash", "claude", "bash")},
		{name: "harness on node", mode: DaemonModeControl, settings: calledFrom("ur.exe", "node.exe")},
		{name: "agent", mode: DaemonModeControl, agent: "reviewer", settings: calledFrom("ur", "bash")},
		{name: "hook", mode: DaemonModeHook, settings: calledFrom("ur", "bash")},
		{name: "unread", mode: DaemonModeControl, settings: func(settings *DaemonSettings) { settings.Processes = testProcessTable{} }},
	} {
		t.Log(test.name)
		func() {
			sidecar, clock, _, _ := newIdleLockSidecar(t)
			started := startTestDaemon(t, test.settings)
			if err := started.daemon.AddSidecar(*sidecar.NetworkId(), sidecar); err != nil {
				t.Fatal(err)
			}
			if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.locked", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return sidecar.Status().State == SidecarStateLocked, nil
			}}); err != nil {
				t.Fatal(err)
			}
			client, err := DialDaemon(context.Background(), started.socketPath, &DaemonHello{Mode: test.mode, Version: testDaemonVersion, Agent: test.agent})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			awaitIdleLock(t, sidecar, clock)
			var locked bool
			if err := client.Call(context.Background(), "synthetic.locked", nil, false, &locked); err != nil {
				t.Fatal(err)
			}
			if locked == test.opens {
				t.Errorf("locked %t", locked)
			}
		}()
	}
}

// A daemon that nobody signed in to yet, on a computer left alone for longer than the idle time: the login that then
// comes finds its Sidecar open, as a hosted network's request does.
func TestARequestOpensTheKeychainThatWaitsForALogin(t *testing.T) {
	withoutTestDaemonRules(t)
	clock := newTestClock()
	instance := openTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore(), idleLockSettings(), clock)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	sidecar := newTestRunningSidecar(t, instance, nil, testSidecarSettings(newTestSidecarPlatform()))
	started := startTestDaemon(t, calledFrom("ur", "bash"))
	started.daemon.SetWaitingSidecar(sidecar)
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.pairable", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return sidecar.checkPairable() == nil, nil
	}}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	awaitTimer(t, clock)
	passIdleTime(clock)
	awaitState(t, instance, SidecarInstanceLocked)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
	var ready bool
	if err := client.Call(context.Background(), "synthetic.pairable", nil, false, &ready); err != nil {
		t.Fatal(err)
	}
	if !ready {
		t.Fatal("the login found the keychain locked")
	}
	// it joined a network, and closed: no request waits for it
	started.daemon.SetWaitingSidecar(nil)
	if len(started.daemon.runningSidecars()) != 0 {
		t.Fatal("the daemon still holds it")
	}
}

// An app that is open looks at the daemon by itself. That opens nothing, and both the status and the event say that the
// idle time locked it, so the app leaves its page as it is.
func TestAQuietRequestIsNoUse(t *testing.T) {
	withoutTestDaemonRules(t)
	sidecar, clock, _, _ := newIdleLockSidecar(t)
	started := startTestDaemon(t, calledFrom("urnetwork"))
	networkId := *sidecar.NetworkId()
	if err := started.daemon.AddSidecar(networkId, sidecar); err != nil {
		t.Fatal(err)
	}
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.state", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return sidecar.Status().IdleLocked, nil
	}}); err != nil {
		t.Fatal(err)
	}
	idleEvents := make(chan bool, 16)
	remove := sidecar.AddEventCallback(func(event SidecarEvent) {
		if wire := newDaemonEvent(nil, nil, &event); wire.Kind == string(SidecarEventState) && wire.State == string(SidecarStateLocked) {
			idleEvents <- wire.IdleLocked
		}
	})
	defer remove()
	client := dialTestDaemon(t, started, DaemonModeControl)
	idleLocked := func(ctx context.Context) bool {
		var locked bool
		if err := client.Call(ctx, "synthetic.state", nil, false, &locked); err != nil {
			t.Fatal(err)
		}
		return locked
	}
	quiet := WithDaemonQuiet(context.Background())
	awaitIdleLock(t, sidecar, clock)
	if !<-idleEvents {
		t.Error("the event reads as the person's lock")
	}
	if !idleLocked(quiet) {
		t.Fatal("a look opened the keychain")
	}
	if idleLocked(context.Background()) {
		t.Fatal("what the person asked for found it locked")
	}
}

// What the daemon itself does for a person holds auto-lock off as a component does, until it no longer hosts the network.
func TestTheDaemonsOwnWorkHoldsOffTheIdleLock(t *testing.T) {
	sidecar, clock, _, _ := newIdleLockSidecar(t)
	working := NewMonitorValue(true)
	started := startTestDaemon(t, func(settings *DaemonSettings) { settings.Busy = working.Value })
	networkId := *sidecar.NetworkId()
	if err := started.daemon.AddSidecar(networkId, sidecar); err != nil {
		t.Fatal(err)
	}
	passIdleTime(clock)
	awaitTimer(t, clock)
	requireState(t, sidecar.instance, SidecarInstanceOpen)
	started.daemon.RemoveSidecar(networkId)
	awaitIdleLock(t, sidecar, clock)
}
