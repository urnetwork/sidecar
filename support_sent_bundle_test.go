//go:build !ios_extension && !sidecar_http && !js

// Exercises retained Support reads from real sealed fixtures with enrollment changes at the attachment read.
package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	supportSentReadClientRef = "01010101010101010101010101010101"
	supportSentReadVersion   = "99.88.10"
)

// Stops one write after its bytes become durable and before the caller can publish its cache.
type supportSentWriteBarrier struct {
	path    string
	durable chan struct{}
	resume  chan struct{}
}

// Places fixture barriers at the sealed attachment read and the durable state write.
type supportSentReadProbe struct {
	SidecarStoreBackend
	attachmentPath string
	afterOpen      atomic.Pointer[func()]
	afterSync      atomic.Pointer[supportSentWriteBarrier]
}

// Invokes the armed fixture after opening the retained attachment.
func (self *supportSentReadProbe) Open(path string) (io.ReadCloser, error) {
	reader, err := self.SidecarStoreBackend.Open(path)
	if err == nil && path == self.attachmentPath {
		if call := self.afterOpen.Swap(nil); call != nil {
			(*call)()
		}
	}
	return reader, err
}

// Lets the write become durable before it pauses at the armed path.
func (self *supportSentReadProbe) SyncDirectory(path string) error {
	if err := self.SidecarStoreBackend.SyncDirectory(path); err != nil {
		return err
	}
	if barrier := self.afterSync.Load(); barrier != nil && path == barrier.path && self.afterSync.CompareAndSwap(barrier, nil) {
		close(barrier.durable)
		<-barrier.resume
	}
	return nil
}

// Keeps both the connect client and API transport in the fixture.
type supportSentReadPlatform struct {
	*testSidecarPlatform
}

// Refuses HTTP requests in process.
func (self supportSentReadPlatform) ApiTransport() http.RoundTripper {
	return failingApiTransport{}
}

// The enrolled Sidecar and the stores used to exercise its retained read.
type supportSentReadFixture struct {
	backend    *supportSentReadProbe
	clock      *supportReadingClock
	instance   *SidecarInstance
	enrollment *testEnrollment
	running    *Sidecar
}

// Opens an actual enrolled Sidecar on memory storage with an inert host credential scanner and transport. Its clock
// answers the scope's retries at once, as many as outlast a step of the Sidecar's own work.
func newSupportSentReadFixture(t *testing.T) supportSentReadFixture {
	t.Helper()
	enrollment := &testEnrollment{networkId: NewId(), sidecarId: NewId()}
	backend := &supportSentReadProbe{
		SidecarStoreBackend: NewSidecarMemoryBackend(),
		attachmentPath:      networkFilePath(enrollment.networkId, supportStoreName+"/"+supportOutboxName(supportSentReadClientRef, ".0")),
	}
	clock, settings := &supportReadingClock{at: time.Now()}, DefaultSupportSettings()
	settings.ScopeRetryInterval = supportReadingRetryInterval
	settings.ScopeAttemptCount = supportReadingAttemptCount
	instance, running := newSupportEnrolledSidecar(t, enrollment, backend, clock, settings)
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	log, err := OpenSupportLog(&SupportLogArgs{Directory: t.TempDir(), Settings: client.Settings(), Deferred: true})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	bundle, err := log.Bundle(&SupportLogBundleArgs{Host: &SupportLogBundleHost{Version: supportSentReadVersion}})
	if err != nil {
		t.Fatal(err)
	}
	item := &supportOutboxItem{ClientRef: supportSentReadClientRef, State: supportOutboxPosted, Logs: true, Manifest: bundle.Manifest}
	store, err := client.supportStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.storeOutboxItem(t.Context(), supportWriteOwner{store: store}, item, [][]byte{bundle.Bytes}, bundle); err != nil {
		t.Fatal(err)
	}
	fixture := supportSentReadFixture{backend: backend, clock: clock, instance: instance, enrollment: enrollment, running: running}
	fixture.requireBundle(t)
	// support_send answers the client_ref with dashes, and the person gives it as they read it
	written := ToolIdTextOf(supportSentReadClientRef)
	if document, err := running.SupportSentBundleForNetwork(t.Context(), enrollment.networkId, written); err != nil || written == supportSentReadClientRef || document == nil {
		t.Fatalf("the enrolled read of %s returned %+v, %v", written, document, err)
	}
	return fixture
}

// Opens an actual enrolled Sidecar of enrollment's network, generation 1, on backend with an inert host credential
// scanner and transport, on clock and with support's settings where they are not nil; closed at the test's end.
func newSupportEnrolledSidecar(t *testing.T, enrollment *testEnrollment, backend SidecarStoreBackend, clock Clock, support *SupportSettings) (*SidecarInstance, *Sidecar) {
	t.Helper()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(enrollment.networkId); err != nil {
		t.Fatal(err)
	}
	enrollment.secrets = instance.secrets(enrollment.networkId, sidecarCoreSecretsNamespace)
	keys := enrollment.keys
	if keys == nil {
		var err error
		keys, err = newSidecarIdentityKeys(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(keys.erase)
	enrollment.keys = keys
	enrollment.bind(t, 1, keys)
	// The token manager checks expiration on the fixture clock, real time where the host has none.
	now := clockOrReal(clock).Now()
	enrollment.byJwt = testClientJwt(fmt.Sprintf(`{"jti":%q,"iat":%d,"exp":%d,"network_id":%q,"client_id":%q,"device_id":%q}`,
		NewId().String(), now.Unix(), now.Add(7*24*time.Hour).Unix(), enrollment.networkId, enrollment.clientId, NewId()))
	if err := persistSidecarByJwt(enrollment.secrets, enrollment.byJwt); err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId, ClientId: enrollment.clientId,
		ConnectInstanceId: NewId(),
	}); err != nil {
		t.Fatal(err)
	}
	host := &testScanCountingHost{store: instance.Store(&enrollment.networkId), scans: NewMonitorValue(0)}
	settings := testSidecarSettings(supportSentReadPlatform{testSidecarPlatform: newTestSidecarPlatform()})
	settings.Clock = clock
	if support != nil {
		settings.Support = support
	}
	running, err := NewSidecar(t.Context(), host, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := running.CloseAndWait(ctx); err != nil {
			t.Errorf("close enrolled Sidecar: %v", err)
		}
	})
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	awaitSupportSentReadGeneration(t, running, 1)
	return instance, running
}

// Waits until the fixture has published the generation or finished stopping it.
func awaitSupportSentReadGeneration(t *testing.T, running *Sidecar, want int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	for {
		generation, changed := running.runningGenerationNumber.Get()
		if generation == want {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("the fixture's running generation is %d, want %d", generation, want)
		}
	}
}

// Reads through the public Core entry point and checks for the exact synthetic bundle.
func (self supportSentReadFixture) requireBundle(t *testing.T) {
	t.Helper()
	document, err := self.running.SupportSentBundleForNetwork(t.Context(), self.enrollment.networkId, supportSentReadClientRef)
	if err != nil || document == nil || document.Header == nil || document.Header.Version != supportSentReadVersion {
		t.Fatalf("the enrolled read returned %+v, %v", document, err)
	}
}

// Takes lock as a step of the Sidecar's own work does, and ends the step when a read first waits for it, after ending;
// the caller defers the step's end too, so a read that never waits leaves nothing held.
func (self supportSentReadFixture) holdUntilWaited(lock sync.Locker, ending func()) (end func()) {
	lock.Lock()
	unlock := sync.OnceFunc(lock.Unlock)
	waited := func() {
		self.clock.onWait.Store(nil)
		unlock()
		if ending != nil {
			ending()
		}
	}
	self.clock.onWait.Store(&waited)
	return unlock
}

// A step of the device's own work, a check of its enrollment or a keychain write, holds a lock of the scope a moment
// at any time: the read tries again and answers the bundle, whether it met the step at its start or once it had read
// the attachment. A step that holds the lock throughout refuses it after ScopeAttemptCount attempts.
func TestSupportSentBundleTriesABusyScopeAgain(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	fixture.instance.stateLock.Lock()
	opened := fixture.instance.networkIdKeychains[fixture.enrollment.networkId]
	fixture.instance.stateLock.Unlock()
	for _, lock := range []sync.Locker{&fixture.running.enrollCheckLock, &opened.persistLock} {
		func() {
			defer fixture.holdUntilWaited(lock, nil)()
			fixture.requireBundle(t)
		}()
	}

	end := func() {}
	defer func() { end() }()
	hold := func() { end = fixture.holdUntilWaited(&fixture.running.enrollCheckLock, nil) }
	fixture.backend.afterOpen.Store(&hold)
	fixture.requireBundle(t)
	if fixture.backend.afterOpen.Load() != nil || fixture.clock.onWait.Load() != nil {
		t.Fatal("the read did not wait for the step that began at its attachment")
	}

	fixture.running.enrollCheckLock.Lock()
	waits := fixture.clock.waits.Load()
	document, err := fixture.running.SupportSentBundleForNetwork(t.Context(), fixture.enrollment.networkId, supportSentReadClientRef)
	fixture.running.enrollCheckLock.Unlock()
	if document != nil || !errors.Is(err, ErrSupportUnavailable) || errors.Is(err, errSupportScopeBusy) {
		t.Fatalf("a scope held throughout answered %+v, %v", document, err)
	}
	if waited := fixture.clock.waits.Load() - waits; waited != supportReadingAttemptCount-1 {
		t.Fatalf("waited %d times for a read of %d attempts", waited, supportReadingAttemptCount)
	}
}

// A read that waited for a held lock never answers from the enrollment that replaced its own meanwhile.
func TestSupportSentBundleRefusesAnEnrollmentChangeWhileItWaits(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	defer fixture.holdUntilWaited(&fixture.running.enrollCheckLock, func() {
		fixture.enrollment.bind(t, 2, fixture.enrollment.keys)
		fixture.enrollment.commitReplacement(t, fixture.running)
		awaitSupportSentReadGeneration(t, fixture.running, 2)
	})()
	document, err := fixture.running.SupportSentBundleForNetwork(t.Context(), fixture.enrollment.networkId, supportSentReadClientRef)
	if document != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the read that waited across enrollment replacement returned %+v, %v", document, err)
	}
	if fixture.clock.onWait.Load() != nil {
		t.Fatal("the read did not wait for the held lock")
	}
	fixture.requireBundle(t)
}

// A retained read discards its document when enrollment changes during the read.
func TestSupportSentBundleRefusesAnEnrollmentChangeDuringRead(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	// Use the real binding fixture to replace the committed enrollment before the reply can leave.
	rebind := func() {
		fixture.enrollment.bind(t, 2, fixture.enrollment.keys)
		fixture.enrollment.commitReplacement(t, fixture.running)
	}
	fixture.backend.afterOpen.Store(&rebind)
	if document, err := fixture.running.SupportSentBundleForNetwork(t.Context(), fixture.enrollment.networkId, supportSentReadClientRef); document != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the read across enrollment replacement returned %+v, %v", document, err)
	}
	if fixture.backend.afterOpen.Load() != nil {
		t.Fatal("the read did not reach the attachment")
	}
}

// Adopting a fresh copy of the same enrolled identity leaves a retained read valid.
func TestSupportSentBundleAcceptsEquivalentIdentityDuringRead(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	fixture.running.stateLock.Lock()
	before := fixture.running.identity
	fixture.running.stateLock.Unlock()
	copyIdentity := func() {
		if err := fixture.running.adoptIdentity(fixture.enrollment.secrets); err != nil {
			t.Error(err)
		}
	}
	fixture.backend.afterOpen.Store(&copyIdentity)
	fixture.requireBundle(t)
	fixture.running.stateLock.Lock()
	after := fixture.running.identity
	fixture.running.stateLock.Unlock()
	if fixture.backend.afterOpen.Load() != nil || before == nil || after == nil || after == before || !after.equal(before) {
		t.Fatal("the read did not cross an equivalent identity copy")
	}
}

// Verified revocation with the identity and its keychain still present prevents a retained read from completing.
func TestSupportSentBundleRefusesRevocationDuringRead(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	revoke := func() {
		fixture.running.enterRevoked(1, fixture.running.currentIdentity().SidecarId)
		awaitSupportSentReadGeneration(t, fixture.running, 0)
	}
	fixture.backend.afterOpen.Store(&revoke)
	if document, err := fixture.running.SupportSentBundleForNetwork(t.Context(), fixture.enrollment.networkId, supportSentReadClientRef); document != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the read across signed revocation returned %+v, %v", document, err)
	}
	if status := fixture.running.Status(); fixture.backend.afterOpen.Load() != nil ||
		status.State != SidecarStateRevoked || status.Reason != SidecarReasonSigned {
		t.Fatalf("the read did not cross signed revocation: %+v", status)
	}
}

// A retained read refuses a network row that is durable while the cache still shows the old row.
func TestSupportSentBundleRefusesNetworkRecordCommitDuringRead(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	row, ok := fixture.running.networkRecordOf(fixture.enrollment.networkId)
	if !ok {
		t.Fatal("missing the fixture's committed network record")
	}
	row.ConnectInstanceId = NewId()
	fixture.requireBundleRefusalDuringWrite(t, stateJsonPath, func() error { return fixture.instance.RecordNetwork(row) })
}

// A durable keychain update cannot authorize the previous cached record before publication.
func TestSupportSentBundleRefusesKeychainCommitDuringRead(t *testing.T) {
	fixture := newSupportSentReadFixture(t)
	record, err := loadSidecarIdentity(fixture.enrollment.secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer record.keys.erase()
	binding, err := VerifySidecarIdentityBinding(record.binding)
	if err != nil {
		t.Fatal(err)
	}
	binding.IssuedAt = binding.IssuedAt.Add(time.Second)
	record.binding, err = NewSidecarIdentityBinding(binding, record.keys.identitySeed, record.keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	encoded := record.encode()
	defer clear(encoded)
	path := networkFilePath(fixture.enrollment.networkId, keychainRecordsName)
	fixture.requireBundleRefusalDuringWrite(t, path, func() error {
		return fixture.enrollment.secrets.Put(sidecarIdentityRecordName, encoded)
	})
}

// Holds the reader on the attachment until the writer is durable, then requires refusal before releasing the writer.
func (self supportSentReadFixture) requireBundleRefusalDuringWrite(t *testing.T, path string, write func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	barrier := &supportSentWriteBarrier{path: path, durable: make(chan struct{}), resume: make(chan struct{})}
	atAttachment, resumeRead := make(chan struct{}), make(chan struct{})
	releaseReader := sync.OnceFunc(func() { close(resumeRead) })
	releaseWriter := sync.OnceFunc(func() { close(barrier.resume) })
	var group sync.WaitGroup
	defer func() {
		cancel()
		releaseReader()
		releaseWriter()
		group.Wait()
	}()
	afterOpen := func() {
		close(atAttachment)
		<-resumeRead
	}
	self.backend.afterOpen.Store(&afterOpen)
	type bundleResult struct {
		document *SupportLogBundleDocument
		err      error
	}
	reply := make(chan bundleResult, 1)
	group.Go(func() {
		document, err := self.running.SupportSentBundleForNetwork(ctx, self.enrollment.networkId, supportSentReadClientRef)
		reply <- bundleResult{document: document, err: err}
	})
	select {
	case <-atAttachment:
	case result := <-reply:
		t.Fatalf("read finished before opening the attachment for %s: %v", path, result.err)
	case <-ctx.Done():
		t.Fatalf("read did not reach the attachment for %s", path)
	}
	self.backend.afterSync.Store(barrier)
	written := make(chan error, 1)
	group.Go(func() { written <- write() })
	select {
	case <-barrier.durable:
	case err := <-written:
		t.Fatalf("write to %s finished before its durable barrier: %v", path, err)
	case <-ctx.Done():
		t.Fatalf("write to %s did not reach its durable barrier", path)
	}
	releaseReader()
	select {
	case result := <-reply:
		if result.document != nil || !errors.Is(result.err, ErrSupportUnavailable) {
			t.Fatalf("read during durable commit to %s returned %+v, %v", path, result.document, result.err)
		}
	case <-ctx.Done():
		t.Fatalf("read waited for publication of %s", path)
	}
	releaseWriter()
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("finish write to %s: %v", path, err)
		}
	case <-ctx.Done():
		t.Fatalf("write to %s did not finish", path)
	}
	self.requireBundle(t)
}

// An open instance retains its enrollment after re-unlocking. A scoped read never opens a cold keychain.
func TestSupportSentBundleScopeRefusesColdKeychain(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	defer enrollment.keys.erase()
	running := newSidecarBase(nil, cheapKeychainSettings())
	running.ctx = t.Context()
	running.instance = instance
	running.networkId = &enrollment.networkId
	if err := running.adoptIdentity(enrollment.secrets); err != nil {
		t.Fatal(err)
	}
	instance.Lock()
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if scope, encoded, err := running.supportStoreScope(enrollment.networkId, nil); scope.keychain != nil ||
		len(encoded) != 0 || !errors.Is(err, ErrSupportUnavailable) {
		clear(encoded)
		t.Fatal("the read accepted a cold keychain")
	}
	instance.stateLock.Lock()
	opened := instance.networkIdKeychains[enrollment.networkId]
	instance.stateLock.Unlock()
	if opened != nil {
		t.Fatal("the read populated the cold keychain cache")
	}
}
