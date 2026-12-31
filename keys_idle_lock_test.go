//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http

package sidecar

// Auto-lock and what follows it (§5.9; owner decision 284): the next use opens the keychain again without a person, the
// person's own lock stays, work in progress holds it off, and the Sidecar goes on where it was.

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func idleLockSettings() *SidecarSettings {
	settings := cheapKeychainSettings()
	settings.KeychainSettings.AutoLockTimeout = 10 * time.Minute
	return settings
}

// Lets the idle time pass and the timer fire.
func passIdleTime(clock *testClock) {
	clock.advance(10 * time.Minute)
	fireTimer(clock)
}

func TestAUseOpensAKeychainThatTheIdleTimeClosed(t *testing.T) {
	instance, clock, _ := autoLockInstance(t)
	passIdleTime(clock)
	awaitState(t, instance, SidecarInstanceLocked)
	if err := instance.Use(); err != nil {
		t.Fatal(err)
	}
	requireState(t, instance, SidecarInstanceOpen)
	if _, err := instance.secrets(testNetworkId, "identity").Get("seed"); err != nil {
		t.Errorf("the secrets stayed closed: %v", err)
	}
	// the next idle time runs from the use
	if remaining := awaitTimer(t, clock); remaining != 10*time.Minute {
		t.Errorf("rearmed for %v", remaining)
	}
	passIdleTime(clock)
	awaitState(t, instance, SidecarInstanceLocked)
}

// A phone that is really locked: it stays shut and says so, and opens once the key store answers.
func TestAUseStaysLockedWhileTheKeyStoreIs(t *testing.T) {
	keyStore := newFakeKeyStore()
	clock := newTestClock()
	instance := openTestInstance(t, NewSidecarMemoryBackend(), keyStore, idleLockSettings(), clock)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	awaitTimer(t, clock)
	passIdleTime(clock)
	awaitState(t, instance, SidecarInstanceLocked)
	keyStore.answer(SidecarKeyStoreLocked)
	if err := instance.Use(); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a locked key store: %v", err)
	}
	requireState(t, instance, SidecarInstanceLocked)
	keyStore.recover()
	if err := instance.Use(); err != nil {
		t.Fatal(err)
	}
	requireState(t, instance, SidecarInstanceOpen)
}

func TestAUseLeavesThePersonsLock(t *testing.T) {
	for name, idleFirst := range map[string]bool{"open": false, "after the idle time": true} {
		t.Log(name)
		func() {
			instance, clock, _ := autoLockInstance(t)
			if idleFirst {
				passIdleTime(clock)
				awaitState(t, instance, SidecarInstanceLocked)
			}
			instance.Lock()
			if err := instance.Use(); !errors.Is(err, ErrSidecarStoreLocked) {
				t.Fatalf("a use undid ur lock: %v", err)
			}
			requireState(t, instance, SidecarInstanceLocked)
			if err := instance.Unlock(nil); err != nil {
				t.Fatal(err)
			}
			awaitTimer(t, clock)
			passIdleTime(clock)
			awaitState(t, instance, SidecarInstanceLocked)
			if err := instance.Use(); err != nil {
				t.Fatalf("the person's lock outlived their unlock: %v", err)
			}
		}()
	}
}

func TestWorkHoldsOffTheIdleLock(t *testing.T) {
	instance, clock, _ := autoLockInstance(t)
	working := NewMonitorValue(true)
	remove := instance.addBusyCheck(working.Value)
	for range 3 {
		passIdleTime(clock)
		if remaining := awaitTimer(t, clock); remaining != 10*time.Minute {
			t.Fatalf("rearmed for %v", remaining)
		}
		requireState(t, instance, SidecarInstanceOpen)
	}
	working.Set(false)
	passIdleTime(clock)
	awaitState(t, instance, SidecarInstanceLocked)
	if err := instance.Use(); err != nil {
		t.Fatal(err)
	}
	awaitTimer(t, clock)
	working.Set(true)
	remove()
	remove()
	passIdleTime(clock)
	awaitState(t, instance, SidecarInstanceLocked)
}

// Lets the idle time pass until it locks sidecar. What the core reads by itself meanwhile starts it again.
func awaitIdleLock(t *testing.T, sidecar *Sidecar, clock *testClock) {
	t.Helper()
	for {
		passIdleTime(clock)
		for armed := false; !armed; {
			state, changed := sidecar.instance.State()
			if state == SidecarInstanceLocked {
				awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
				return
			}
			select {
			case <-clock.timerArmed:
				armed = true
			case <-changed:
			case <-t.Context().Done():
				t.Fatal("the idle time never locked it")
			}
		}
	}
}

// A Sidecar that is online on platform, with one component, and its idle time running.
func newIdleLockSidecar(t *testing.T) (*Sidecar, *testClock, *testActiveComponent, *testSidecarPlatform) {
	t.Helper()
	return newIdleLockSidecarWith(t, idleLockSettings())
}

func newIdleLockSidecarWith(t *testing.T, settings *SidecarSettings) (*Sidecar, *testClock, *testActiveComponent, *testSidecarPlatform) {
	t.Helper()
	clock := newTestClock()
	instance := openTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore(), settings, clock)
	enrollment := enrollTestInstance(t, instance)
	awaitTimer(t, clock)
	component := &testActiveComponent{name: "harness"}
	platform := newTestSidecarPlatform()
	platform.connected.Set(true)
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(platform), component)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateOnline })
	return sidecar, clock, component, platform
}

// What reads the keychain can meet the lock before the run loop hears of it. It is the idle time's then too, so an app goes on
// at the person's next use, and theirs where they locked it.
func TestAReadThatMeetsTheIdleLockNamesIt(t *testing.T) {
	for _, byPerson := range []bool{false, true} {
		sidecar, _, _, _ := newIdleLockSidecar(t)
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		// its run loop has ended, so the read is the only one to say it
		if err := sidecar.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		if byPerson {
			sidecar.instance.Lock()
		}
		sidecar.connectIdentityFailed(ErrSidecarStoreLocked, nil)
		if status := sidecar.Status(); status.State != SidecarStateLocked || status.IdleLocked == byPerson {
			t.Errorf("locked by the person %t: %+v", byPerson, status)
		}
	}
}

func TestAUseBringsTheSidecarBackAfterTheIdleTime(t *testing.T) {
	sidecar, clock, _, _ := newIdleLockSidecar(t)
	identity := sidecar.Identity()
	awaitIdleLock(t, sidecar, clock)
	unenrolled := atomic.Bool{}
	remove := sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState && event.State == SidecarStateUnenrolled {
			unenrolled.Store(true)
		}
	})
	defer remove()
	if !sidecar.Status().IdleLocked {
		t.Fatal("the idle time's lock reads as another")
	}
	ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
	defer cancel()
	if err := sidecar.Use(ctx); err != nil {
		t.Fatal(err)
	}
	if state := sidecar.Status().State; state == SidecarStateLocked {
		t.Fatal("a use answered before the Sidecar had left Locked")
	}
	if sidecar.Status().IdleLocked {
		t.Error("it is open, and still reads as locked by the idle time")
	}
	sidecar.AwaitResumed(ctx)
	if state := sidecar.Status().State; state != SidecarStateOnline {
		t.Fatalf("what is sent now would be refused: %s", state)
	}
	if unenrolled.Load() {
		t.Error("it showed as not enrolled on the way back")
	}
	if back := sidecar.Identity(); back == nil || !back.equal(identity) {
		t.Errorf("another identity came back: %+v", back)
	}
}

// An app sets a device up where it reads that it isn't enrolled, which ends the client it has. So an enrolled one never
// says that while it starts, as after the person's own lock or a restart.
func TestAnEnrolledSidecarNeverStartsAsNotEnrolled(t *testing.T) {
	sidecar, _, _, _ := newIdleLockSidecar(t)
	sidecar.instance.Lock()
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked && !status.IdleLocked })
	unenrolled := atomic.Bool{}
	remove := sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState && event.State == SidecarStateUnenrolled {
			unenrolled.Store(true)
		}
	})
	defer remove()
	if err := sidecar.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateOnline })
	if unenrolled.Load() {
		t.Error("it showed as not enrolled on its way online")
	}
}

// A program or a session, whatever serves: nobody touches the screen for an hour, and it goes on.
func TestARunGoesOnThroughTheIdleTime(t *testing.T) {
	sidecar, clock, component, _ := newIdleLockSidecar(t)
	generation := sidecar.Status().Generation
	component.active.Store(true)
	for range 6 {
		passIdleTime(clock)
		awaitTimer(t, clock)
		if status := sidecar.Status(); status.State != SidecarStateOnline || status.Generation != generation {
			t.Fatalf("the run lost its Sidecar: %+v", status)
		}
	}
	component.active.Store(false)
	awaitIdleLock(t, sidecar, clock)
}

// A folder that takes its time to list what it holds, which is nothing. A restore lists it twice: for the parts of an
// export, and for the export.
type testSlowFolder struct {
	StorageFolder
	first  sync.Once
	listed chan struct{}
	answer chan struct{}
}

func (self *testSlowFolder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	self.first.Do(func() { close(self.listed) })
	<-self.answer
	return nil
}

// A person started a restore and watches it, and nobody touches the phone: its keys stay for as long as it runs, and ten
// minutes from its end.
func TestARestoreGoesOnThroughAPhonesIdleTime(t *testing.T) {
	settings := idleLockSettings()
	settings.KeychainSettings.AutoLockIgnoresReads = true
	sidecar, clock, _, _ := newIdleLockSidecarWith(t, settings)
	folder := &testSlowFolder{listed: make(chan struct{}), answer: make(chan struct{})}
	ended := make(chan error, 1)
	go func() {
		_, err := sidecar.StorageImport(t.Context(), folder, SidecarActConfirmed)
		ended <- err
	}()
	select {
	case <-folder.listed:
	case err := <-ended:
		t.Fatalf("the restore ended before it read its folder: %v", err)
	}

	clock.advance(11 * time.Minute)
	fireTimer(clock)
	awaitTimer(t, clock)
	requireState(t, sidecar.instance, SidecarInstanceOpen)
	close(folder.answer)
	if err := <-ended; !errors.Is(err, ErrStorageExportInvalid) {
		t.Fatalf("an empty folder: %v", err)
	}

	clock.advance(9 * time.Minute)
	fireTimer(clock)
	if remaining := awaitTimer(t, clock); remaining != time.Minute {
		t.Fatalf("nine minutes after its end the keys stay for %v", remaining)
	}
	requireState(t, sidecar.instance, SidecarInstanceOpen)
	clock.advance(time.Minute)
	fireTimer(clock)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked && status.IdleLocked })
}

// Answers the first request once the test lets it, and no later one before its caller gives up.
type testSilentStore struct {
	evs    http.Handler
	asked  chan struct{}
	answer chan struct{}
}

func (self *testSilentStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.asked <- struct{}{}
	select {
	case <-self.answer:
		self.evs.ServeHTTP(writer, request)
	case <-request.Context().Done():
	}
}

// A move whose other device went silent keeps the keys for the ten minutes a hold lasts without progress and for the
// idle time after them, not until somebody ends the move. An answer of the store's starts the ten minutes again.
func TestAMoveWhosePeerNeverAnswersLetsTheIdleLockCome(t *testing.T) {
	settings := idleLockSettings()
	settings.KeychainSettings.AutoLockIgnoresReads = true
	sidecar, clock, _, _ := newIdleLockSidecarWith(t, settings)
	move := newStorageClashTest(t)
	move.sourceRepo("answered", protocol.RepoKind_REPO_KIND_GENERAL, "answered", 1)
	move.sourceRepo("silent", protocol.RepoKind_REPO_KIND_GENERAL, "silent", 1)
	store := &testSilentStore{evs: move.source, asked: make(chan struct{}, 8), answer: make(chan struct{})}
	move.sourceClient = newEvsTestClient(t, store, newEvsTestStore(t)).client
	engine := move.engine()
	engine.args.Hold = sidecar.holdOpen
	move.propose(engine)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := engine.Start(ctx, move.migrationId, Id{}, SidecarActConfirmed)
		ended <- err
	}()
	awaitAsked := func() {
		t.Helper()
		select {
		case <-store.asked:
		case err := <-ended:
			t.Fatalf("the move ended: %v", err)
		}
	}
	idle := func(by time.Duration, want time.Duration) {
		t.Helper()
		clock.advance(by)
		fireTimer(clock)
		if remaining := awaitTimer(t, clock); remaining != want {
			t.Fatalf("the keys stay for %v, want %v", remaining, want)
		}
		requireState(t, sidecar.instance, SidecarInstanceOpen)
	}

	awaitAsked()
	idle(9*time.Minute, 10*time.Minute)
	store.answer <- struct{}{}
	awaitAsked()
	// ten without an answer since, and the idle time
	idle(10*time.Minute, 10*time.Minute)
	idle(9*time.Minute, time.Minute)
	clock.advance(time.Minute)
	fireTimer(clock)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked && status.IdleLocked })
	select {
	case err := <-ended:
		t.Fatalf("the lock ended the move: %v", err)
	default:
	}
	cancel()
	if err := <-ended; err == nil {
		t.Fatal("a move whose store never answered succeeded")
	}
}

// A store of one object, whose bytes come once the test lets them.
type testHeldExport struct {
	StorageExportSource
	opened chan struct{}
	answer chan struct{}
}

func (self *testHeldExport) NetworkId() Id { return testNetworkId }

func (self *testHeldExport) GenesisSha256() []byte { return make([]byte, sha256.Size) }

func (self *testHeldExport) Tip() *bridge.AuthPin { return &bridge.AuthPin{} }

func (self *testHeldExport) Time() time.Time { return time.UnixMilli(1) }

func (self *testHeldExport) List(ctx context.Context, keyPrefix string, after string, limit int) ([]*StorageObject, string, bool, error) {
	content := sha256.Sum256([]byte("content"))
	return []*StorageObject{{Key: ConfigEntryKey(testNetworkId, 0), ByteCount: int64(len("content")), Sha256: content[:]}}, "", false, nil
}

func (self *testHeldExport) Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error) {
	close(self.opened)
	<-self.answer
	return io.NopCloser(strings.NewReader("content")), nil
}

// The person's own lock closes the keys at once while an export runs, and neither the export's bytes nor its end open
// them again.
func TestThePersonsLockWinsOverAnExport(t *testing.T) {
	sidecar, _, _, _ := newIdleLockSidecar(t)
	folder, err := NewStorageDirFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := &testHeldExport{opened: make(chan struct{}), answer: make(chan struct{})}
	ended := make(chan error, 1)
	go func() {
		// as StorageExport runs it
		ctx, release := sidecar.holdOpen(t.Context())
		defer release()
		_, err := ExportStorage(ctx, &StorageExportArgs{Source: source, Folder: folder, Sign: func(body []byte) (*bridge.Signed, error) {
			return sidecar.Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body, nil)
		}})
		ended <- err
	}()
	select {
	case <-source.opened:
	case err := <-ended:
		t.Fatalf("the export ended before it copied: %v", err)
	}
	requireState(t, sidecar.instance, SidecarInstanceOpen)
	sidecar.instance.Lock()
	requireState(t, sidecar.instance, SidecarInstanceLocked)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
	close(source.answer)
	if err := <-ended; !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("an export past the person's lock: %v", err)
	}
	requireState(t, sidecar.instance, SidecarInstanceLocked)
	if err := sidecar.Use(t.Context()); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a use undid the person's lock: %v", err)
	}
}

func TestThePersonsLockIsNoIdleLock(t *testing.T) {
	sidecar, clock, _, _ := newIdleLockSidecar(t)
	awaitIdleLock(t, sidecar, clock)
	sidecar.instance.Lock()
	if sidecar.Status().IdleLocked {
		t.Error("a page would stay open behind the person's lock")
	}
	if err := sidecar.Use(context.Background()); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a use undid ur lock: %v", err)
	}
}

// A network whose own keychain fails stays Locked behind an open instance (D-CORE-15). What is asked then is answered at
// once and does not wait for a network that no wait opens: `ur status` said nothing to a person who had put an old keychain
// back (START-6). Once the record reads again the next use opens the network.
func TestAUseDoesNotWaitForAKeychainThatFails(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	if err := enrollment.secrets.Put(sidecarConnectIdentityRecordName, []byte("synthetic damage, no connect identity record")); err != nil {
		t.Fatal(err)
	}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	for range 2 {
		if err := sidecar.Use(ctx); !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("a use of a network whose keychain fails ended with %v", err)
		}
		if state := sidecar.Status().State; state != SidecarStateLocked {
			t.Fatalf("a network whose keychain fails is %s", state)
		}
		requireState(t, instance, SidecarInstanceOpen)
	}
	if err := enrollment.secrets.Delete(sidecarConnectIdentityRecordName); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.Use(ctx); err != nil {
		t.Fatalf("a use of a network whose keychain reads again ended with %v", err)
	}
	if state := sidecar.Status().State; state == SidecarStateLocked {
		t.Fatal("a use answered before the network had left Locked")
	}
}

// Holds the run loop where it has read the identity from an open keychain and has not left Locked yet.
type testHeldIdentityComponent struct {
	testActiveComponent
	reached  chan struct{}
	released chan struct{}
}

func (self *testHeldIdentityComponent) Identified() {
	close(self.reached)
	<-self.released
}

// Between the keychain's opening and the state it brings, Status says that Locked is for a moment: a phone that a push woke
// just then gave up as on a locked one.
func TestStatusSaysThatAnOpenKeychainIsBeingRead(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	held := &testHeldIdentityComponent{
		testActiveComponent: testActiveComponent{name: "held-identity"}, reached: make(chan struct{}), released: make(chan struct{}),
	}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()), held)
	release := sync.OnceFunc(func() { close(held.released) })
	// before the close, which waits for the run loop
	t.Cleanup(release)
	select {
	case <-held.reached:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the run loop never read the identity")
	}
	if status := sidecar.Status(); status.State != SidecarStateLocked || !status.Opening {
		t.Errorf("while the keychain is read the status is %+v", status)
	}
	release()
	if status := awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State != SidecarStateLocked }); status.Opening {
		t.Errorf("an open Sidecar is still opening: %+v", status)
	}
	instance.Lock()
	if status := awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked }); status.Opening {
		t.Errorf("a locked Sidecar is opening: %+v", status)
	}
}

// A network whose own keychain fails is locked for good, and says so by the event that tells of it: nothing comes after that
// one, so what waited while the keychain was read would wait on.
func TestStatusSaysNoLongerThatAFailedKeychainIsBeingRead(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	if err := enrollment.secrets.Put(sidecarConnectIdentityRecordName, []byte("synthetic damage, no connect identity record")); err != nil {
		t.Fatal(err)
	}
	instance.Lock()
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	statuses := make(chan SidecarStatus, 1)
	remove := sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventRefused {
			select {
			case statuses <- sidecar.Status():
			default:
			}
		}
	})
	defer remove()
	if status := sidecar.Status(); status.State != SidecarStateLocked || status.Opening {
		t.Errorf("behind a locked key store the status is %+v", status)
	}
	if err := sidecar.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	select {
	case status := <-statuses:
		if status.State != SidecarStateLocked || status.Opening {
			t.Errorf("as its keychain failed the status is %+v", status)
		}
	case <-time.After(sidecarTestTimeout):
		t.Fatal("nothing told of the failed keychain")
	}
}

// With no network the wait ends by its ctx, and is not repeated for what is sent next.
func TestTheWaitForTheClientEndsOffline(t *testing.T) {
	sidecar, clock, _, platform := newIdleLockSidecar(t)
	awaitIdleLock(t, sidecar, clock)
	platform.connected.Set(false)
	if err := sidecar.Use(context.Background()); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	sidecar.AwaitResumed(ended)
	// would wait for good
	sidecar.AwaitResumed(context.Background())
}

// The tests' receiver has listened once.
func awaitMailListen(t *testing.T, receivers *mailReceiverTestWorld) {
	t.Helper()
	for {
		count, changed := receivers.listenCalls.Get()
		if 0 < count {
			return
		}
		select {
		case <-changed:
		case <-t.Context().Done():
			t.Fatal("mail never listened")
		}
	}
}

// Mail is on and receiving on a phone that nobody touches. Its own reads don't prolong the idle time: after ten minutes the
// keys are gone and its listener has ended, and the person's next touch starts it again.
func TestAPhonesMailEndsWithTheIdleLock(t *testing.T) {
	mail := newMailClientTestWorld(t)
	ApplyMobileMailSettings(mail.client.settings, MailHostProfileAndroid)
	mail.enable()
	first, second := newMailReceiverTestWorld(t, nil), newMailReceiverTestWorld(t, nil)
	next := make(chan *MailReceiver, 2)
	next <- first.newReceiver(nil)
	next <- second.newReceiver(nil)
	mail.client.componentSeams = &mailComponentSeams{
		mayReceive: func() bool { return true },
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			if !args.YieldsToIdleLock {
				t.Error("a phone's listener holds off the idle lock")
			}
			return <-next, func() {}, nil
		},
	}

	clock, settings := newTestClock(), idleLockSettings()
	settings.KeychainSettings.AutoLockIgnoresReads = true
	instance := openTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore(), settings, clock)
	enrollTestInstanceIn(t, instance, testNetworkId)
	awaitTimer(t, clock)
	platform := newTestSidecarPlatform()
	platform.connected.Set(true)
	networkId := testNetworkId
	sidecar := newTestRunningSidecar(t, instance, &networkId, testSidecarSettings(platform), mail.client)
	awaitMailListen(t, first)

	clock.advance(5 * time.Minute)
	if err := instance.secrets(testNetworkId, mailComponentName).Put("read", []byte("by itself")); err != nil {
		t.Fatal(err)
	}
	clock.advance(5 * time.Minute)
	fireTimer(clock)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked && status.IdleLocked })
	for name, ended := range map[string]<-chan struct{}{"listener": first.listener.closed, "receiver": first.receiver.done} {
		select {
		case <-ended:
		case <-t.Context().Done():
			t.Fatalf("the %s outlived the keys", name)
		}
	}

	if err := sidecar.Use(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitMailListen(t, second)
	// it says so, and never that something is wrong
	for {
		status, err := mail.client.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !status.Enabled || status.Receiver.Problem != "" && !status.Receiver.Starting {
			t.Fatalf("mail came back with %+v", status)
		}
		if status.Receiver.Running {
			return
		}
		runtime.Gosched()
	}
}

// Which hosts' receivers hold off the idle lock: a phone's doesn't, and a page's does by its listen
// (TestSocketListenCountsAsAtWorkUnlessItYields), whatever is on elsewhere in the network.
func TestAPagesReceiverHoldsOffTheIdleLock(t *testing.T) {
	for profile, yields := range map[MailHostProfile]bool{
		MailHostProfileDaemon: false, MailHostProfilePage: false, MailHostProfileAndroid: true, MailHostProfileIos: true,
	} {
		mail := newMailClientTestWorld(t)
		mail.client.settings.Profile = profile
		receivers, built := newMailReceiverTestWorld(t, nil), 0
		mail.client.componentSeams = &mailComponentSeams{
			mayReceive: func() bool { return true },
			factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
				built += 1
				if args.YieldsToIdleLock != yields {
					t.Errorf("a receiver of the profile %q yields: %t", profile, args.YieldsToIdleLock)
				}
				return receivers.newReceiver(nil), func() {}, nil
			},
		}
		ctx, cancel := context.WithCancel(t.Context())
		run := &mailComponentRun{ctx: ctx, cancel: cancel}
		mail.enable()
		binding, _, err := mail.client.bound()
		if err != nil {
			t.Fatal(err)
		}
		mail.client.passReceive(run, binding)
		if built != 1 {
			t.Errorf("%d receivers of the profile %q", built, profile)
		}
		cancel()
		mail.client.stopReceiver(run)
	}
}

// A computer that runs ur goes on receiving. In a page mail that is on, for a device elsewhere maybe, is no work.
func TestMailHoldsOffTheIdleLockButOnAPhone(t *testing.T) {
	mail := newMailClientTestWorld(t)
	mail.enable()
	for profile, active := range map[MailHostProfile]bool{MailHostProfileDaemon: true, MailHostProfilePage: false, MailHostProfileAndroid: false, MailHostProfileIos: false} {
		mail.client.settings.Profile = profile
		if mail.client.Active() != active {
			t.Errorf("mail on with the profile %q counts as at work: %t", profile, !active)
		}
	}
}
