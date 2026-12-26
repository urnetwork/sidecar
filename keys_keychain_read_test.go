package sidecar

// Reads of the keychain's records that stay in keychain.ur, gkm's generations: they pass each other and a write in
// flight, and what the keychain's locks guard stands. A medium holds each step where the test wants it.

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The steps on keychain.ur that a keychainReadGate can hold.
const (
	// the first read of the file by whoever opened it
	keychainReadGateRead = "read"
	// a write's sync of its new file, before the swap
	keychainReadGateSync = "sync"
	// a write's sync of the directory, once the new file is swapped in and before its positions are
	keychainReadGateSwapped = "swapped"
)

// Memory whose next armed step waits for the test. Safe for concurrent use.
type keychainReadGate struct {
	SidecarStoreBackend
	stateLock sync.Mutex
	stepHolds map[string]*keychainReadHold
}

// One held step: entered closes when it stops, and it goes on once the test lets it, or ends.
type keychainReadHold struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// Lets the step go on. Safe to call again.
func (self *keychainReadHold) letGo() {
	self.once.Do(func() { close(self.release) })
}

// Holds the next step of this name, until the test's end at the latest, so a failed test leaves nobody waiting.
func (self *keychainReadGate) hold(t *testing.T, step string) *keychainReadHold {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := &keychainReadHold{entered: make(chan struct{}), release: make(chan struct{})}
	self.stepHolds[step] = held
	t.Cleanup(held.letGo)
	return held
}

// Waits where the step is held.
func (self *keychainReadGate) pass(step string) {
	self.stateLock.Lock()
	held := self.stepHolds[step]
	delete(self.stepHolds, step)
	self.stateLock.Unlock()
	if held != nil {
		close(held.entered)
		<-held.release
	}
}

func (self *keychainReadGate) Open(path string) (io.ReadCloser, error) {
	in, err := self.SidecarStoreBackend.Open(path)
	if err != nil || !strings.HasSuffix(path, keychainRecordsName) {
		return in, err
	}
	return &keychainReadGateReader{ReadCloser: in, gate: self}, nil
}

func (self *keychainReadGate) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &keychainReadGateFile{SidecarStoreBackendFile: file, gate: self}, nil
}

func (self *keychainReadGate) SyncDirectory(path string) error {
	if strings.HasSuffix(path, keychainRecordsName) {
		self.pass(keychainReadGateSwapped)
	}
	return self.SidecarStoreBackend.SyncDirectory(path)
}

// keychain.ur open for reading.
type keychainReadGateReader struct {
	io.ReadCloser
	gate *keychainReadGate
}

func (self *keychainReadGateReader) Read(p []byte) (int, error) {
	self.gate.pass(keychainReadGateRead)
	return self.ReadCloser.Read(p)
}

// A file on its way in.
type keychainReadGateFile struct {
	SidecarStoreBackendFile
	gate *keychainReadGate
}

func (self *keychainReadGateFile) Sync() error {
	self.gate.pass(keychainReadGateSync)
	return self.SidecarStoreBackendFile.Sync()
}

// A record's value, or why there is none.
type keychainReadAnswer struct {
	value []byte
	err   error
}

// Two agents' generation records on a gated medium, the second past the first in the file.
type keychainReadWorld struct {
	instance *SidecarInstance
	gate     *keychainReadGate
	secrets  SidecarSecrets
}

const (
	keychainReadFirst  = "agent-a/gen/00000000000000000001"
	keychainReadSecond = "agent-b/gen/00000000000000000001"
)

func newKeychainReadWorld(t *testing.T) *keychainReadWorld {
	t.Helper()
	gate := &keychainReadGate{SidecarStoreBackend: NewSidecarMemoryBackend(), stepHolds: map[string]*keychainReadHold{}}
	instance := newInstanceOn(t, gate, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	world := &keychainReadWorld{instance: instance, gate: gate, secrets: instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace)}
	for name, value := range map[string]string{keychainReadFirst: "synthetic a1", keychainReadSecond: "synthetic b1"} {
		if err := world.secrets.Put(name, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if !indexedKeychainRecord(gkmUpkeepSecretsNamespace + "/" + keychainReadFirst) {
		t.Fatal("a generation's record is resident, so these tests read no file")
	}
	return world
}

// Reads name beside the test.
func (self *keychainReadWorld) read(name string) <-chan keychainReadAnswer {
	ended := make(chan keychainReadAnswer, 1)
	go func() {
		value, err := self.secrets.Get(name)
		ended <- keychainReadAnswer{value: value, err: err}
	}()
	return ended
}

// Whether a record's read is parked at a lock of the keychain.
func keychainReadParked() bool {
	const calls = "sidecar.(*keychain).getRecord"
	return testParkedAt("chan send", calls) || testParkedAt("sync.RWMutex.RLock", calls)
}

// The answer of a read that nothing the test holds may hold up.
func requireKeychainReadPasses[T any](t *testing.T, what string, ended <-chan T) T {
	t.Helper()
	var answer T
	awaitTestState(t, what, func() bool {
		select {
		case answer = <-ended:
			return true
		default:
		}
		if keychainReadParked() {
			t.Fatalf("%s waits at a lock of the keychain", what)
		}
		return false
	})
	return answer
}

// Fails the test unless a read answers want.
func requireKeychainRead(t *testing.T, what string, answer keychainReadAnswer, want string) {
	t.Helper()
	if answer.err != nil || !bytes.Equal(answer.value, []byte(want)) {
		t.Fatalf("%s answers %q, %v, not %q", what, answer.value, answer.err, want)
	}
}

// One agent's read, held at the medium, holds up no other: not of another agent's record and not of the same one. Each
// once waited for the one before to have opened, read and closed the file.
func TestKeychainReadsPassEachOther(t *testing.T) {
	world := newKeychainReadWorld(t)
	held := world.gate.hold(t, keychainReadGateRead)
	first := world.read(keychainReadFirst)
	<-held.entered
	second := requireKeychainReadPasses(t, "another agent's read", world.read(keychainReadSecond))
	same := requireKeychainReadPasses(t, "a second read of the held record", world.read(keychainReadFirst))
	held.letGo()
	requireKeychainRead(t, "another agent's read", second, "synthetic b1")
	requireKeychainRead(t, "a second read of the held record", same, "synthetic a1")
	requireKeychainRead(t, "the held read", <-first, "synthetic a1")
}

// A read passes a write that has not come to its swap, with what stands until then, and every read after the write
// answers what it wrote, with the records behind it found where they moved to.
func TestAKeychainReadPassesAWriteAndSeesItAfter(t *testing.T) {
	world := newKeychainReadWorld(t)
	held := world.gate.hold(t, keychainReadGateSync)
	written := make(chan error, 1)
	longer := "synthetic a2, which moves what follows it"
	go func() { written <- world.secrets.Put(keychainReadFirst, []byte(longer)) }()
	<-held.entered
	before := requireKeychainReadPasses(t, "a read of the record being written", world.read(keychainReadFirst))
	other := requireKeychainReadPasses(t, "a read of another record", world.read(keychainReadSecond))
	held.letGo()
	requireKeychainRead(t, "a read before the swap", before, "synthetic a1")
	requireKeychainRead(t, "another record's read before the swap", other, "synthetic b1")
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	requireKeychainRead(t, "a read after the write", <-world.read(keychainReadFirst), longer)
	requireKeychainRead(t, "another record's read after the write", <-world.read(keychainReadSecond), "synthetic b1")
}

// A read that comes while a write has swapped the file and not yet moved the positions waits for them, so it never
// looks for a record in one file at its place in another.
func TestAKeychainReadPairsTheFileWithItsPositions(t *testing.T) {
	world := newKeychainReadWorld(t)
	held := world.gate.hold(t, keychainReadGateSwapped)
	written := make(chan error, 1)
	longer := "synthetic a2, which moves what follows it"
	go func() { written <- world.secrets.Put(keychainReadFirst, []byte(longer)) }()
	<-held.entered
	moved := world.read(keychainReadSecond)
	awaitTestState(t, "the read's wait for the positions", func() bool {
		select {
		case answer := <-moved:
			t.Fatalf("a read between the swap and its positions ended with %q, %v", answer.value, answer.err)
		default:
		}
		return keychainReadParked()
	})
	held.letGo()
	requireKeychainRead(t, "the moved record's read", <-moved, "synthetic b1")
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	requireKeychainRead(t, "the written record's read", <-world.read(keychainReadFirst), longer)
}

// A removal ends only once no read begun before it can still answer the record, and no read after it answers it.
func TestARemovedKeychainRecordIsNotReadAgain(t *testing.T) {
	world := newKeychainReadWorld(t)
	held := world.gate.hold(t, keychainReadGateRead)
	reading := world.read(keychainReadSecond)
	<-held.entered
	removed := make(chan error, 1)
	go func() { removed <- world.secrets.Delete(keychainReadSecond) }()
	awaitTestState(t, "the removal's wait for the read", func() bool {
		select {
		case err := <-removed:
			t.Fatalf("the removal ended with %v while a read of the record was under way", err)
		default:
		}
		const calls = "sidecar.(*keychain).commitRecords"
		return testParkedAt("chan send", calls) || testParkedAt("sync.RWMutex.Lock", calls)
	})
	held.letGo()
	requireKeychainRead(t, "the read begun before the removal", <-reading, "synthetic b1")
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	if answer := <-world.read(keychainReadSecond); !errors.Is(answer.err, ErrSidecarStoreAbsent) || answer.value != nil {
		t.Fatalf("a removed record reads %q, %v", answer.value, answer.err)
	}
	requireKeychainRead(t, "the record that stays", <-world.read(keychainReadFirst), "synthetic a1")
}

// A lock waits for no read, and a read it overtakes answers no value. The keychain an unlock opens reads the records anew.
func TestALockEndsAKeychainReadInFlight(t *testing.T) {
	world := newKeychainReadWorld(t)
	held := world.gate.hold(t, keychainReadGateRead)
	reading := world.read(keychainReadFirst)
	<-held.entered
	locked := make(chan struct{})
	go func() {
		defer close(locked)
		world.instance.Lock()
	}()
	select {
	case <-locked:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("a lock waits for a read")
	}
	held.letGo()
	if answer := <-reading; !errors.Is(answer.err, ErrSidecarStoreLocked) || answer.value != nil {
		t.Fatalf("a read the lock overtook answers %q, %v", answer.value, answer.err)
	}
	if answer := <-world.read(keychainReadFirst); !errors.Is(answer.err, ErrSidecarStoreLocked) {
		t.Fatalf("a locked keychain reads %q, %v", answer.value, answer.err)
	}
	if err := world.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	requireKeychainRead(t, "a read after the unlock", <-world.read(keychainReadFirst), "synthetic a1")
}

// Counts the bytes read from keychain.ur on a medium in memory, whose readers it hands on as they are.
type keychainReadCounter struct {
	SidecarStoreBackend
	readByteCount atomic.Int64
}

func (self *keychainReadCounter) Open(path string) (io.ReadCloser, error) {
	in, err := self.SidecarStoreBackend.Open(path)
	if err != nil || !strings.HasSuffix(path, keychainRecordsName) {
		return in, err
	}
	counted := keychainReadCountedReader{ReadCloser: in, readByteCount: &self.readByteCount}
	if seeker, ok := in.(io.Seeker); ok {
		return struct {
			keychainReadCountedReader
			io.Seeker
		}{counted, seeker}, nil
	}
	return counted, nil
}

type keychainReadCountedReader struct {
	io.ReadCloser
	readByteCount *atomic.Int64
}

func (self keychainReadCountedReader) Read(p []byte) (int, error) {
	n, err := self.ReadCloser.Read(p)
	self.readByteCount.Add(int64(n))
	return n, err
}

// A record behind many others costs a keychain in memory, as an ephemeral daemon's is, the chunk it is in. It once
// cost every chunk before it as well, so each agent's read grew with the number of agents.
func TestAKeychainReadInMemoryOpensItsChunkAlone(t *testing.T) {
	backend := &keychainReadCounter{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	secrets := instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace)
	if err := secrets.Put(keychainReadFirst, make([]byte, 16*sealChunkByteCount)); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Put(keychainReadSecond, []byte("synthetic b1")); err != nil {
		t.Fatal(err)
	}
	backend.readByteCount.Store(0)
	value, err := secrets.Get(keychainReadSecond)
	requireKeychainRead(t, "the last record's read", keychainReadAnswer{value: value, err: err}, "synthetic b1")
	// the seal's header, and the chunks of the record's name and value, the last with what its reader looks ahead
	if read := backend.readByteCount.Load(); 3*sealChunkByteCount < read {
		t.Fatalf("a read of 12 bytes took %d from the medium", read)
	}
}

// Each step of an agent's turn asks for its repo's key, which gkm's client reads from the keychain. One agent's read
// held at the medium lets another agent have its key.
func TestGkmAnAgentsKeyPassesAnotherAgentsRead(t *testing.T) {
	world := newKeychainReadWorld(t)
	signer := newGkmTestSigner("sponsor")
	client := newGkmRecordsTestClient(t, world.instance, signer, &gkmClientRecordsTestApi{}, false)
	key := func(repoId Id) <-chan error {
		ended := make(chan error, 1)
		go func() {
			key, err := client.RepoKey(t.Context(), repoId, 1)
			if err == nil && key.RepoId() != repoId {
				err = errors.New("another repo's key")
			}
			ended <- err
		}()
		return ended
	}
	repoIds := []Id{gkmTestId("agent a's repo"), gkmTestId("agent b's repo")}
	for index, repoId := range repoIds {
		first, rotate, err := NewGkmFirstGeneration(repoId, gkmTestId([]string{"group a", "group b"}[index]), gkmTestArgs(GkmCauseRequest))
		if err != nil {
			t.Fatal(err)
		}
		if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: gkmTestGeneration(t, signer, rotate), key: first}); err != nil {
			t.Fatal(err)
		}
		if err := <-key(repoId); err != nil {
			t.Fatal(err)
		}
	}
	held := world.gate.hold(t, keychainReadGateRead)
	first := key(repoIds[0])
	<-held.entered
	if err := requireKeychainReadPasses(t, "another agent's key", key(repoIds[1])); err != nil {
		t.Fatal(err)
	}
	held.letGo()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}
