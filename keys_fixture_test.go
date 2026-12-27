// What the keychain's tests share: a key store and a clock a test steers, and the steps every test
// repeats. Each test owns its own medium.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"maps"
	"sync"
	"testing"
	"time"
)

// The processes a test's Sidecar reads its callers' ancestry from: the system's with this process at the top, where the
// system gives any (daemon_peer_process_test.go), else nil.
var testSettingsProcesses ProcessTable

// The default settings for a test's Sidecar or daemon: its callers' ancestry is testSettingsProcesses', so that whoever
// runs the tests, a person or an agent, is no part of what they show.
func testDefaultSettings() *SidecarSettings {
	settings := DefaultSidecarSettings()
	settings.Ingest.Processes = testSettingsProcesses
	return settings
}

// The pass at its least cost, so a suite runs Argon2id many times. A test about the default cost says
// so, and §5.9's numbers are held in settings_test.go.
func cheapKeychainSettings() *SidecarSettings {
	settings := validSidecarSettings()
	settings.Log = NewNoopLogger()
	settings.KeychainSettings.PassMemoryByteCount = 64 * 1024
	settings.KeychainSettings.PassIterationCount = 1
	settings.KeychainSettings.PassThreadCount = 1
	return settings
}

// A key store a test steers: it answers readStatus and writeStatus while they are set, and works
// otherwise. Every call is counted, so a test can show nothing was asked of it.
type fakeKeyStore struct {
	stateLock   sync.Mutex
	nameValues  map[string][]byte
	readStatus  *SidecarKeyStoreStatus
	writeStatus *SidecarKeyStoreStatus
	writeCount  int
	deleteCount int
}

// A working store holding nothing.
func newFakeKeyStore() *fakeKeyStore {
	return &fakeKeyStore{nameValues: map[string][]byte{}}
}

// Keeps a copy, unless a status is set.
func (self *fakeKeyStore) PutSecret(name string, value []byte) SidecarKeyStoreStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writeStatus != nil {
		return *self.writeStatus
	}
	self.writeCount += 1
	self.nameValues[name] = bytes.Clone(value)
	return SidecarKeyStoreOk
}

// A copy, Absent, or the status set.
func (self *fakeKeyStore) GetSecret(name string) ([]byte, SidecarKeyStoreStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.readStatus != nil {
		return nil, *self.readStatus
	}
	value, ok := self.nameValues[name]
	if !ok {
		return nil, SidecarKeyStoreAbsent
	}
	return bytes.Clone(value), SidecarKeyStorePresent
}

// Forgets name, unless a status is set.
func (self *fakeKeyStore) DeleteSecret(name string) SidecarKeyStoreStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writeStatus != nil {
		return *self.writeStatus
	}
	self.deleteCount += 1
	delete(self.nameValues, name)
	return SidecarKeyStoreOk
}

// Every read and write answers status from here on, as a store that locked or broke does.
func (self *fakeKeyStore) answer(status SidecarKeyStoreStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readStatus = &status
	self.writeStatus = &status
}

// Back to working, with what it held.
func (self *fakeKeyStore) recover() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readStatus = nil
	self.writeStatus = nil
}

// Loses every item, as a wiped keychain does.
func (self *fakeKeyStore) lose() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nameValues = map[string][]byte{}
}

// What it holds.
func (self *fakeKeyStore) snapshot() map[string][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return maps.Clone(self.nameValues)
}

// A clock a test moves, and a timer that fires when the test says.
type testClock struct {
	stateLock sync.Mutex
	current   time.Time
	// what the run loop last armed, which a test reads to see the timer is set
	timerArmed chan time.Duration
	// fires the armed timer
	timerFire chan time.Time
}

// A fixed date, so a test repeats.
func newTestClock() *testClock {
	return &testClock{
		current:    time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC),
		timerArmed: make(chan time.Duration, 64),
		timerFire:  make(chan time.Time),
	}
}

// What a SidecarInstance reads as now.
func (self *testClock) now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

// Moves the clock, backward with a negative by.
func (self *testClock) advance(by time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.current = self.current.Add(by)
}

// Reports what was armed, and answers the channel a test fires.
func (self *testClock) after(timeout time.Duration) <-chan time.Time {
	self.timerArmed <- timeout
	return self.timerFire
}

// An instance on the given medium and clock, closed at the test's end. Its auto-lock is off unless
// settings turn it on.
func openTestInstance(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore, settings *SidecarSettings,
	clock *testClock) *SidecarInstance {
	t.Helper()
	instance := buildTestInstance(t, backend, keyStore, settings, clock)
	t.Cleanup(instance.Close)
	return instance
}

// The same instance, which the caller closes: a Cleanup would hold it and its medium to the test's end.
func buildTestInstance(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore, settings *SidecarSettings,
	clock *testClock) *SidecarInstance {
	t.Helper()
	instance, err := newSidecarInstance(
		context.Background(),
		&SidecarInstanceArgs{Backend: backend, KeyStore: keyStore, Settings: settings},
		clock.now,
		clock.after,
		rand.Reader,
	)
	if err != nil {
		t.Fatal(err)
	}
	return instance
}

// An instance with no auto-lock, for a test about something else.
func newInstanceOn(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore) *SidecarInstance {
	t.Helper()
	settings := cheapKeychainSettings()
	settings.KeychainSettings.AutoLockTimeout = 0
	return openTestInstance(t, backend, keyStore, settings, newTestClock())
}

// Gives a bare Sidecar what every Sidecar that a daemon hosts has: its network, and an open store that keeps its runs. The
// daemon reads them to tell an agent's call from a person's, and takes every caller for an agent's where they don't read
// (Daemon.HarnessAncestor). No run is in it, so a call of the test's own process is the person's. A Sidecar that stands
// Locked leaves that state, as it does once its store is open: a person's request waits for that (Sidecar.Use).
func withTestRuns(t *testing.T, sidecar *Sidecar, networkId Id) *Sidecar {
	t.Helper()
	if sidecar.settings == nil {
		sidecar.settings = cheapKeychainSettings()
	}
	if sidecar.log == nil {
		sidecar.log = NewNoopLogger()
	}
	if sidecar.networkId == nil {
		sidecar.networkId = &networkId
	}
	if sidecar.instance == nil {
		sidecar.instance = newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
		if err := sidecar.instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		enrollTestNetwork(t, sidecar.instance, *sidecar.networkId)
	}
	if sidecar.lifecycleState() == SidecarStateLocked && !sidecar.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	return sidecar
}

// Every file and its bytes, for proving nothing changed.
func backendSnapshot(t *testing.T, backend SidecarStoreBackend) map[string][]byte {
	t.Helper()
	entries, err := backend.List("")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := map[string][]byte{}
	for _, entry := range entries {
		reader, err := backend.Open(entry.Name)
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		snapshot[entry.Name] = content
	}
	return snapshot
}

// Fails on any file added, gone or changed since want.
func requireSameBackend(t *testing.T, want map[string][]byte, backend SidecarStoreBackend) {
	t.Helper()
	got := backendSnapshot(t, backend)
	if !maps.EqualFunc(want, got, bytes.Equal) {
		t.Errorf("the backend changed: had %d files, has %d", len(want), len(got))
		for path := range got {
			if !bytes.Equal(want[path], got[path]) {
				t.Errorf("%s differs", path)
			}
		}
		for path := range want {
			if _, ok := got[path]; !ok {
				t.Errorf("%s is gone", path)
			}
		}
	}
}

// Overwrites path with content, as damage on the medium would.
func putBackendFile(t *testing.T, backend SidecarStoreBackend, path string, content []byte) {
	t.Helper()
	if err := writeBackendFile(backend, path, content); err != nil {
		t.Fatal(err)
	}
}

// The bytes at path, which must be there.
func readBackend(t *testing.T, backend SidecarStoreBackend, path string) []byte {
	t.Helper()
	content, err := readBackendFile(backend, path, 16*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// Whose enrollTestNetwork's networks are.
var testEnrolledSignIn = SidecarSignIn{MemberId: Id{0xa1}, ClientId: Id{0xc1}}

// One enrolled network, as CORE-M1-09 leaves it.
func enrollTestNetwork(t *testing.T, instance *SidecarInstance, networkId Id) *keychain {
	t.Helper()
	opened, err := instance.createKeychain(networkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.secrets("identity").Put("seed", []byte("synthetic seed of "+networkId.String())); err != nil {
		t.Fatal(err)
	}
	record := SidecarNetworkRecord{
		NetworkId:         networkId,
		ClientId:          NewId(),
		SidecarId:         NewId(),
		ConnectInstanceId: NewId(),
		MemberId:          testEnrolledSignIn.MemberId,
	}
	if instance.startOverPending(networkId) {
		// the new device of a network that was started over, whose first generation this is
		record.Generation = 1
		err = instance.commitNetworkRecord(record, false, func() error { return nil })
	} else {
		err = instance.RecordNetwork(record)
	}
	if err != nil {
		t.Fatal(err)
	}
	return opened
}

// A class's store for a network.
func storeOf(t *testing.T, instance *SidecarInstance, networkId Id, class string) SidecarStore {
	t.Helper()
	store, err := instance.Store(&networkId).Directory(class, class)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// putStoreFile, which must work.
func writeStoreFile(t *testing.T, store SidecarStore, name string, content []byte) {
	t.Helper()
	if err := putStoreFile(store, name, content); err != nil {
		t.Fatal(err)
	}
}

// A whole file by a writer's steps.
func putStoreFile(store SidecarStore, name string, content []byte) error {
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// A whole file, or what stopped the read.
func readStoreFile(store SidecarStore, name string) ([]byte, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Fails unless name holds want.
func requireStoreFile(t *testing.T, store SidecarStore, name string, want []byte) {
	t.Helper()
	got, err := readStoreFile(store, name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s: %d bytes, want %d", name, len(got), len(want))
	}
}

// Fails unless the instance reads want now.
func requireState(t *testing.T, instance *SidecarInstance, want SidecarInstanceState) {
	t.Helper()
	if state := instance.state.Value(); state != want {
		t.Errorf("state %s, want %s", state, want)
	}
}

// A medium whose next temp file stops at one step until the test lets it go, as a slow fsync or a slow
// write does: at its Sync, inside a commit's lock, or at a numbered write, before it. Safe for
// concurrent use.
type gateBackend struct {
	SidecarStoreBackend
	stateLock sync.Mutex
	armed     bool
	// the write, counting from 1, that stops; 0 stops the Sync
	writeNumber int
	// the next Remove stops
	removeArmed bool
	// closes when the file stops, and the file goes on once release closes
	entered chan struct{}
	release chan struct{}
}

// A copy of the current U, for a test comparing keys, or ErrSidecarStoreLocked.
func (self *SidecarInstance) currentUnlockKey() ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	unlockKey, ok := self.generationUnlockKeys[self.unlockGeneration]
	if !ok {
		return nil, ErrSidecarStoreLocked
	}
	return bytes.Clone(unlockKey), nil
}

// Over memory, armed for nothing yet.
func newGateBackend() *gateBackend {
	return &gateBackend{
		SidecarStoreBackend: NewSidecarMemoryBackend(),
		entered:             make(chan struct{}),
		release:             make(chan struct{}),
	}
}

// Stops the next Remove, before it lands.
func (self *gateBackend) armRemove() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeArmed = true
}

// Stops if a Remove is armed, then removes.
func (self *gateBackend) Remove(path string) error {
	armed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		armed := self.removeArmed
		self.removeArmed = false
		return armed
	}()
	if armed {
		self.stop()
	}
	return self.SidecarStoreBackend.Remove(path)
}

// Stops the next temp file at its Sync.
func (self *gateBackend) armSync() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.armed = true
	self.writeNumber = 0
}

// Stops the next temp file at its write of writeNumber.
func (self *gateBackend) armWrite(writeNumber int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.armed = true
	self.writeNumber = writeNumber
}

// The next temp file takes what is armed.
func (self *gateBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.armed {
		return file, nil
	}
	self.armed = false
	return &gateFile{SidecarStoreBackendFile: file, backend: self, writeNumber: self.writeNumber}, nil
}

// Waits for the test.
func (self *gateBackend) stop() {
	close(self.entered)
	<-self.release
}

// A temp file that stops once.
type gateFile struct {
	SidecarStoreBackendFile
	backend     *gateBackend
	writeNumber int
	writeCount  int
}

// Stops at the armed write, before it lands.
func (self *gateFile) Write(p []byte) (int, error) {
	self.writeCount += 1
	if self.writeCount == self.writeNumber {
		self.backend.stop()
	}
	return self.SidecarStoreBackendFile.Write(p)
}

// Stops if armed at 0.
func (self *gateFile) Sync() error {
	if self.writeNumber == 0 {
		self.backend.stop()
	}
	return self.SidecarStoreBackendFile.Sync()
}

// A medium whose next directory sync of one path fails once its rename has gone through, as a
// directory's fsync can with EIO. Safe for concurrent use.
type syncFaultBackend struct {
	SidecarStoreBackend
	stateLock sync.Mutex
	faultPath string
}

// The next SyncDirectory of path fails.
func (self *syncFaultBackend) failNextSync(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.faultPath = path
}

// Fails once at the armed path.
func (self *syncFaultBackend) SyncDirectory(path string) error {
	fault := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.faultPath == "" || path != self.faultPath {
			return false
		}
		self.faultPath = ""
		return true
	}()
	if fault {
		return errMediumFault
	}
	return self.SidecarStoreBackend.SyncDirectory(path)
}
