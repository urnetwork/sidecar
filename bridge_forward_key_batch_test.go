// The Forwarder's signing keys made durable together (QD-1837; DESIGN-DETAILS 4.2.2's store): a head's keys are
// written through the store's batch and synced once before the head's record, a cut between the two records the head
// again, and a key the disk did not keep is not taken as held.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's store with batches, as the VPN component's is: a record CreateBatched commits waits for SyncBatch, which
// a kill leaves readable and a power cut tears (cut); a torn record fails its Open, as a sealed one fails to open; and a
// head/ record committed while a record waits for its sync is noted, which no test allows.
type testForwarderBatchStore struct {
	*testForwarderStore
	// what SyncBatch answers before it syncs, nil for nothing (a kill, a failed flush)
	onSync func() error

	stateLock sync.Mutex
	unsynced  map[string]bool
	torn      map[string]bool
	// the head/ records committed while a record waited for its sync
	early        []string
	batchedCount int
	syncCount    int
	// keys/ records written durably at their Commit, which a head's keys are not
	durableKeyCount int
}

var _ ForwarderBatchStore = (*testForwarderBatchStore)(nil)

func newTestForwarderBatchStore(store *testForwarderStore) *testForwarderBatchStore {
	return &testForwarderBatchStore{testForwarderStore: store, unsynced: map[string]bool{}, torn: map[string]bool{}}
}

func (self *testForwarderBatchStore) Open(name string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	torn := self.torn[name]
	self.stateLock.Unlock()
	if torn {
		return nil, fmt.Errorf("%w: a torn record", ErrSidecarStoreFailed)
	}
	return self.testForwarderStore.Open(name)
}

func (self *testForwarderBatchStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.testForwarderStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &testForwarderBatchWriter{SidecarStoreWriter: writer, store: self, name: name}, nil
}

func (self *testForwarderBatchStore) CreateBatched(name string) (SidecarStoreWriter, error) {
	writer, err := self.testForwarderStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &testForwarderBatchWriter{SidecarStoreWriter: writer, store: self, name: name, batched: true}, nil
}

func (self *testForwarderBatchStore) SyncBatch() error {
	if self.onSync != nil {
		if err := self.onSync(); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.unsynced)
	self.syncCount += 1
	return nil
}

// A power cut: every record waiting for its sync is torn. The names torn, sorted.
func (self *testForwarderBatchStore) cut() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range self.unsynced {
		self.torn[name] = true
		names = append(names, name)
	}
	clear(self.unsynced)
	slices.Sort(names)
	return names
}

// The store's counts and waiting records at once.
func (self *testForwarderBatchStore) counts() (batchedCount int, syncCount int, durableKeyCount int, unsyncedCount int, early []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.batchedCount, self.syncCount, self.durableKeyCount, len(self.unsynced), slices.Clone(self.early)
}

// One record on its way into the batch store.
type testForwarderBatchWriter struct {
	SidecarStoreWriter
	store   *testForwarderBatchStore
	name    string
	batched bool
}

func (self *testForwarderBatchWriter) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	store := self.store
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	delete(store.torn, self.name)
	if self.batched {
		store.unsynced[self.name] = true
		store.batchedCount += 1
		return nil
	}
	delete(store.unsynced, self.name)
	if strings.HasPrefix(self.name, forwarderSigningKeyPrefix) {
		store.durableKeyCount += 1
	}
	if strings.HasPrefix(self.name, forwarderHeadPrefix) && 0 < len(store.unsynced) {
		store.early = append(store.early, self.name)
	}
	return nil
}

// A world whose heads carry keyCount signing keys' keys/ files, its Forwarder over a store with batches: the world, the
// store and the keys.
func newTestForwarderBatchWorld(t *testing.T, keyCount int) (*testForwarderWorld, *testForwarderBatchStore, [][]byte) {
	world := newTestForwarderWorld(t)
	store := newTestForwarderBatchStore(world.forwardStore)
	world.store = store
	keys := [][]byte{}
	world.forwardHeads.files = map[string][]byte{}
	for i := range keyCount {
		publicKey := bridge.TestSigningKey(fmt.Sprintf("forwarder-batch-key-%d", i)).PublicKey()
		path, data, err := ConfigSigningKeyFile(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		world.forwardHeads.files[path] = data
		keys = append(keys, publicKey)
	}
	return world, store, keys
}

// Every key reads back from the Forwarder's key store, from memory or its records, with neither the head nor api asked.
func testForwarderBatchKeysRead(t *testing.T, world *testForwarderWorld, forwarder *Forwarder, keys [][]byte) {
	t.Helper()
	reads := world.forwardHeads.reads.Load()
	for i, publicKey := range keys {
		found, err := forwarder.signingKeys.Lookup(context.Background(), bridge.SigningKeyHash(publicKey))
		if err != nil || !bytes.Equal(found, publicKey) {
			t.Fatalf("key %d reads back %d bytes: %v", i, len(found), err)
		}
	}
	if world.forwardHeads.reads.Load() != reads {
		t.Fatalf("a look-up read the head")
	}
}

// A head's keys go through the store's batch, none durably on its own, and one sync makes them durable before the
// head's record is committed; a restart that finds the head recorded writes and syncs nothing more.
func TestAHeadsKeysAreDurableTogetherBeforeItsRecord(t *testing.T) {
	const keyCount = 5
	world, store, keys := newTestForwarderBatchWorld(t, keyCount)
	forwarder := world.forwarder()
	if status := forwarder.Status(); world.stateCount() != 1 || status.CompileCount != 1 || status.CompileErrorCount != 0 {
		t.Fatalf("the first compile: %+v, %v", status, world.events.list())
	}
	batchedCount, syncCount, durableKeyCount, unsyncedCount, early := store.counts()
	if batchedCount != keyCount || syncCount != 1 || durableKeyCount != 0 || unsyncedCount != 0 || len(early) != 0 {
		t.Fatalf("%d batched, %d syncs, %d durable keys, %d waiting, heads recorded early %v", batchedCount, syncCount,
			durableKeyCount, unsyncedCount, early)
	}
	if heads, held := world.stored(forwarderHeadPrefix), world.stored(forwarderSigningKeyPrefix); len(heads) != 1 || len(held) != keyCount {
		t.Fatalf("the store holds heads %v and keys %v", heads, held)
	}
	testForwarderBatchKeysRead(t, world, forwarder, keys)

	forwarder.Close()
	restarted := world.forwarder()
	if status := restarted.Status(); !proto.Equal(status.CompiledPin, world.net.log.State().Pin()) {
		t.Fatalf("the restart's status %+v", status)
	}
	if batched, syncs, _, _, _ := store.counts(); batched != keyCount || syncs != 1 {
		t.Fatalf("a restart over the recorded head batched %d and synced %d", batched, syncs)
	}
	testForwarderBatchKeysRead(t, world, restarted, keys)
}

// A Forwarder cut between a head's keys and their sync records no head. A kill there leaves the keys readable, and the
// restart writes none again but syncs them before it records the head; a power cut tears them, and the restart writes
// each again from the head, which it reads again, before the one sync and the head's record.
func TestACutBetweenAHeadsKeysAndTheirSyncRecordsTheHeadAgain(t *testing.T) {
	const keyCount = 4
	for _, cut := range []string{"kill", "power"} {
		world, store, keys := newTestForwarderBatchWorld(t, keyCount)
		ctx, cancel := context.WithCancel(context.Background())
		killed := errors.New("the test killed the component")
		store.onSync = func() error {
			cancel()
			return killed
		}
		forwarder := world.forwarderIn(ctx)
		<-forwarder.done
		batchedCount, syncCount, _, unsyncedCount, _ := store.counts()
		if world.stateCount() != 0 || len(world.stored(forwarderHeadPrefix)) != 0 || batchedCount != keyCount || syncCount != 0 ||
			unsyncedCount != keyCount {
			t.Fatalf("%s: the cut compile left %v, %v; %d batched, %d syncs, %d waiting", cut, world.events.list(),
				world.stored(""), batchedCount, syncCount, unsyncedCount)
		}
		wantBatched := keyCount
		if cut == "power" {
			if torn := store.cut(); len(torn) != keyCount {
				t.Fatalf("the power cut tore %v", torn)
			}
			wantBatched += keyCount
		}
		store.onSync = nil
		reads := world.forwardHeads.reads.Load()
		restarted := world.forwarder()
		if status := restarted.Status(); world.stateCount() != 1 || status.CompileErrorCount != 0 || world.forwardHeads.reads.Load() == reads {
			t.Fatalf("%s: the restart's compile: %+v, %v", cut, status, world.events.list())
		}
		batchedCount, syncCount, durableKeyCount, unsyncedCount, early := store.counts()
		if batchedCount != wantBatched || syncCount != 1 || durableKeyCount != 0 || unsyncedCount != 0 || len(early) != 0 ||
			len(world.stored(forwarderHeadPrefix)) != 1 {
			t.Fatalf("%s: %d batched, %d syncs, %d durable keys, %d waiting, heads recorded early %v, heads %v", cut,
				batchedCount, syncCount, durableKeyCount, unsyncedCount, early, world.stored(forwarderHeadPrefix))
		}
		testForwarderBatchKeysRead(t, world, restarted, keys)
		restarted.Close()
		cancel()
	}
}

// A sync that fails is a compile that did not run, with no head recorded; the retry writes no key again, as each reads,
// and syncs before it records the head.
func TestAFailedKeySyncIsRetriedBeforeTheHeadIsRecorded(t *testing.T) {
	const keyCount = 3
	world, store, keys := newTestForwarderBatchWorld(t, keyCount)
	failed := false
	store.onSync = func() error {
		if failed {
			return nil
		}
		failed = true
		return errors.New("the test's drive refused a flush")
	}
	forwarder := world.forwarder()
	if status := forwarder.Status(); world.stateCount() != 0 || status.CompileErrorCount != 1 || len(world.stored(forwarderHeadPrefix)) != 0 {
		t.Fatalf("the failed sync: %+v, %v", status, world.stored(""))
	}
	world.advance(forwarder, world.settings.CompileRetryInterval)
	if status := forwarder.Status(); world.stateCount() != 1 || status.CompileErrorCount != 1 || len(world.stored(forwarderHeadPrefix)) != 1 {
		t.Fatalf("the retry: %+v, %v", status, world.stored(""))
	}
	batchedCount, syncCount, durableKeyCount, unsyncedCount, early := store.counts()
	if batchedCount != keyCount || syncCount != 1 || durableKeyCount != 0 || unsyncedCount != 0 || len(early) != 0 {
		t.Fatalf("%d batched, %d syncs, %d durable keys, %d waiting, heads recorded early %v", batchedCount, syncCount,
			durableKeyCount, unsyncedCount, early)
	}
	testForwarderBatchKeysRead(t, world, forwarder, keys)
}

// A key the disk did not keep is out of memory as well, so the next Keep writes it rather than taking it as held; over
// records that batch nothing, keepBatched writes durably, as Keep does.
func TestASigningKeyTheDiskDidNotKeepIsNotHeld(t *testing.T) {
	disk := newTestConfigClientStore()
	store, err := newSigningKeyStore(nil, disk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := bridge.TestSigningKey("forwarder-batch-unkept").PublicKey()
	keyHash := bridge.SigningKeyHash(publicKey)
	disk.failCommitCount = 1
	if _, err := store.Keep(publicKey); err == nil {
		t.Fatal("a key the disk refused was kept")
	}
	if held, err := store.holds(keyHash); err != nil || held {
		t.Fatalf("a key the disk refused is held: %t, %v", held, err)
	}
	if _, err := store.Keep(publicKey); err != nil {
		t.Fatal(err)
	}
	if held, err := store.holds(keyHash); err != nil || !held {
		t.Fatalf("the key kept on the second try: %t, %v", held, err)
	}

	other := bridge.TestSigningKey("forwarder-batch-unbatched").PublicKey()
	otherHash := bridge.SigningKeyHash(other)
	disk.failCommitCount = 1
	if err := store.keepBatched(otherHash, other); err == nil {
		t.Fatal("a batched key the disk refused was kept")
	}
	if held, err := store.holds(otherHash); err != nil || held {
		t.Fatalf("a batched key the disk refused is held: %t, %v", held, err)
	}
	if err := store.keepBatched(otherHash, other); err != nil {
		t.Fatal(err)
	}
	fresh, err := newSigningKeyStore(nil, disk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if found, err := fresh.Lookup(context.Background(), otherHash); err != nil || !bytes.Equal(found, other) {
		t.Fatalf("the batched key on disk: %d bytes, %v", len(found), err)
	}
}
