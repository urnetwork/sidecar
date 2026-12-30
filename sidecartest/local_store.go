// Local stores on T2 (§22.4; D-TEST-19; owner decision 816): a holder's store as the root's local backend
// (sidecar.OpenStorageBackend) keeps it, on a FakeFs, and FakeBlobs' local engine, which runs the hosted store's
// suites unchanged on that backend.
//
//	LocalStore   one store's directory on one disk: what Net.Store gives for a holder, opened as a process of the
//	             holder's that lives while its ctx does, and read by the oracle and CC5 through Objects
//	FakeBlobs    with SIDECAR_STORE_BACKEND=local (or FakeBlobsSettings.Backend local, or UseLocal on an empty
//	             store), each cluster's objects live in a local backend of their own, in the directory
//	             blobs-<cluster id> of one FakeFs, under the fake's fault, count, dump and delay layer, which is
//	             unchanged: a schedule's plans, a request's deadline, the settle rule and the key prefix rule are the
//	             fake's as in memory, and the disk's own faults (FaultOpFs, on the same queue) reach the backend's
//	             every write, sync and rename. The ETag stays the MD5 of the bytes, so a caller sees the same store on
//	             either engine.
//	holder       ReopenLocal is a holder's restart from its directory alone: the process that had the store dies
//	             with whatever it had in memory, and every backend opens again on a process of the new ctx, its
//	             key index rebuilt from what the backend lists. A request while that process is dead fails as a
//	             connection to a dead holder does, never reaching the disk. The oracle (InspectContext) reads a dead
//	             holder's store as a power cut would leave it (FakeFs.Durable), on a copy with no faults, so a check
//	             between a crash and the restart changes nothing on the disk and counts toward no plan's Nth. A read
//	             of the oracle's that the holder dies under reads that store too
//
// Readings: the clusters keep the fake's ids (meta-1, seg-1), each a backend's "local" or "local-segments" cluster
// underneath, so a hosted suite's placement reads the same on both engines; a held store's own ids are the backend's
// (storage-service's OpenStorageService). Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// FakeBlobsSettings.Backend's values, and SIDECAR_STORE_BACKEND's.
const (
	FakeBlobsBackendMemory = "memory"
	FakeBlobsBackendLocal  = "local"
)

// The environment variable that runs FakeBlobs on the local backend (D-TEST-19).
const StoreBackendEnv = "SIDECAR_STORE_BACKEND"

// The backend SIDECAR_STORE_BACKEND names: local for "local", memory otherwise.
func StoreBackendFromEnv() string {
	if os.Getenv(StoreBackendEnv) == FakeBlobsBackendLocal {
		return FakeBlobsBackendLocal
	}
	return FakeBlobsBackendMemory
}

// A request to a holder whose process is dead, as a client sees it: no answer.
var ErrLocalStoreDead = errors.New("the store's holder is not running")

// The directory a FakeBlobs cluster's backend keeps on the disk.
func FakeBlobsDirectory(clusterId string) string {
	return "blobs-" + clusterId
}

// A local backend's settings under the fake: the fake judges each request's deadline, so the backend's own bound is
// past any schedule's span and never fires first.
func fakeBlobsBackendSettings(barriers *BarrierDriver) *sidecar.StorageBackendSettings {
	settings := sidecar.DefaultStorageBackendSettings()
	settings.RequestTimeout = 10000 * time.Hour
	settings.StreamTimeout = 10000 * time.Hour
	if barriers != nil {
		settings.Blocking = barriers.Blocking
	}
	return settings
}

// The fake's local backends: see the file header.
type fakeBlobsLocal struct {
	store    *FakeBlobs
	disk     *FakeFs
	settings *sidecar.StorageBackendSettings

	stateLock sync.Mutex
	process   *FakeFsProcess
	backends  map[string]*sidecar.StorageBackend
	// the store as a power cut would leave it, opened for the oracle while the holder is dead; nil until asked
	snapshot map[string]*sidecar.StorageBackend
	// how many times the backends opened
	openCount int
}

// Moves the fake's objects onto local backends on disk, nil for a disk of the fake's own on its fault queue. The
// store must be empty and in memory. The backends open on a process that lives as long as the test; a holder takes
// them over with ReopenLocal.
func (self *FakeBlobs) UseLocal(disk *FakeFs) error {
	if disk == nil {
		disk = NewFakeFs(self.faults, self.settings.Disk)
	}
	unlock := self.lockClusters()
	defer unlock()
	if self.localStore() != nil {
		return errors.New("the fake store is local already")
	}
	for clusterId, cluster := range self.clusters {
		if 0 < len(cluster.sortedKeys) {
			return fmt.Errorf("cluster %s holds objects in memory", clusterId)
		}
	}
	local := &fakeBlobsLocal{store: self, disk: disk, settings: fakeBlobsBackendSettings(self.barriers)}
	if err := local.openWithLocks(context.Background()); err != nil {
		return err
	}
	self.stateLock.Lock()
	self.local = local
	self.stateLock.Unlock()
	for clusterId, cluster := range self.clusters {
		cluster.engine = &fakeBlobLocalEngine{local: local, clusterId: clusterId}
	}
	return self.reindexWithLocks(InspectContext(context.Background()))
}

// Whether the objects live on local backends.
func (self *FakeBlobs) Local() bool {
	return self.localStore() != nil
}

// The local backends, nil in memory.
func (self *FakeBlobs) localStore() *fakeBlobsLocal {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.local
}

// The local backends' disk, nil in memory.
func (self *FakeBlobs) Disk() *FakeFs {
	local := self.localStore()
	if local == nil {
		return nil
	}
	return local.disk
}

// How many times the local backends opened, 0 in memory.
func (self *FakeBlobs) LocalOpenCount() int {
	local := self.localStore()
	if local == nil {
		return 0
	}
	local.stateLock.Lock()
	defer local.stateLock.Unlock()
	return local.openCount
}

// A holder's restart from its directory alone: the process that had the store dies, if it has not, and every
// cluster's backend opens again, as a process that lives while ctx does (an actor's context makes it that actor's, so a
// crash on the disk kills it). Each cluster's key index is rebuilt from what its backend lists.
func (self *FakeBlobs) ReopenLocal(ctx context.Context) error {
	local := self.localStore()
	if local == nil {
		return errors.New("the fake store is in memory")
	}
	unlock := self.replaceClusterLocks()
	defer unlock()
	if err := local.openWithLocks(ctx); err != nil {
		return err
	}
	// when the holder dies, a request its crash ended parks holding its cluster's lock: the locks are replaced, so the
	// oracle and the next start reach the store
	context.AfterFunc(ctx, func() {
		self.replaceClusterLocks()()
	})
	return self.reindexWithLocks(InspectContext(context.Background()))
}

// Kills the process that has the local store, as a holder's death does, leaving the disk as it stands.
func (self *FakeBlobs) KillLocal() {
	local := self.localStore()
	if local == nil {
		return
	}
	local.stateLock.Lock()
	defer local.stateLock.Unlock()
	if local.process != nil {
		local.process.Kill()
	}
}

// Closes the local backends that are open, waiting for their requests: what ends a Net.
func (self *FakeBlobs) Close() {
	local := self.localStore()
	if local == nil {
		return
	}
	local.stateLock.Lock()
	defer local.stateLock.Unlock()
	if local.process != nil && !local.process.Dead() {
		for _, backend := range local.backends {
			_ = backend.Close()
		}
	}
	local.closeSnapshotWithLock()
}

// Takes every cluster's lock, in the order of their ids, and gives what releases them.
func (self *FakeBlobs) lockClusters() func() {
	clusterIds := slices.Sorted(maps.Keys(self.clusters))
	unlocks := []func(){}
	for _, clusterId := range clusterIds {
		unlocks = append(unlocks, self.clusters[clusterId].lock())
	}
	return func() {
		for _, unlock := range slices.Backward(unlocks) {
			unlock()
		}
	}
}

// Gives every cluster a new lock, held, and what releases them: a restart's, since a request the old process's crash
// ended parks holding the lock it took. A request still at work on an old lock is on the dead process, so it fails.
func (self *FakeBlobs) replaceClusterLocks() func() {
	clusterIds := slices.Sorted(maps.Keys(self.clusters))
	mutexes := []*fakeBlobClusterLock{}
	for _, clusterId := range clusterIds {
		mutex := newFakeBlobClusterLock()
		mutex.held <- struct{}{}
		self.clusters[clusterId].mutex.Swap(mutex).abandon()
		mutexes = append(mutexes, mutex)
	}
	return func() {
		for _, mutex := range slices.Backward(mutexes) {
			mutex.unlock()
		}
	}
}

// Rebuilds each cluster's index from its engine, under every cluster's lock.
func (self *FakeBlobs) reindexWithLocks(ctx context.Context) error {
	for clusterId, cluster := range self.clusters {
		engine, ok := cluster.engine.(*fakeBlobLocalEngine)
		if !ok {
			continue
		}
		keys, err := engine.keys(ctx)
		if err != nil {
			return fmt.Errorf("cluster %s: %w", clusterId, err)
		}
		cluster.sortedKeys = keys
	}
	return nil
}

// Opens every cluster's backend on a new process of ctx, the old process killed first. Under every cluster's lock.
func (self *fakeBlobsLocal) openWithLocks(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.process != nil {
		// a dead process's memory goes with it: its backends are dropped, never closed, as a killed holder's are
		self.process.Kill()
	}
	self.closeSnapshotWithLock()
	process := self.disk.Process(ctx)
	backends := map[string]*sidecar.StorageBackend{}
	for _, clusterId := range slices.Sorted(maps.Keys(self.store.clusters)) {
		backend, err := sidecar.OpenStorageBackend(process, FakeBlobsDirectory(clusterId), self.store.clock, self.settings)
		if err != nil {
			process.Kill()
			return fmt.Errorf("cluster %s: %w", clusterId, err)
		}
		backends[clusterId] = backend
	}
	self.process = process
	self.backends = backends
	self.openCount += 1
	return nil
}

func (self *fakeBlobsLocal) closeSnapshotWithLock() {
	for _, backend := range self.snapshot {
		_ = backend.Close()
	}
	self.snapshot = nil
}

// The backend a request on clusterId goes to: the holder's while it runs; while it is dead, for the oracle alone,
// the store as a power cut would leave it.
func (self *fakeBlobsLocal) backend(ctx context.Context, clusterId string) (sidecar.BlobCluster, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	backends := self.backends
	if self.process == nil || self.process.Dead() {
		if !isInspecting(ctx) {
			return nil, ErrLocalStoreDead
		}
		if self.snapshot == nil {
			durable := self.disk.Durable()
			snapshot := map[string]*sidecar.StorageBackend{}
			for _, snapshotClusterId := range slices.Sorted(maps.Keys(self.store.clusters)) {
				backend, err := sidecar.OpenStorageBackend(durable, FakeBlobsDirectory(snapshotClusterId), self.store.clock, self.settings)
				if err != nil {
					for _, opened := range snapshot {
						_ = opened.Close()
					}
					return nil, fmt.Errorf("the dead holder's store, as a power cut leaves it: %w", err)
				}
				snapshot[snapshotClusterId] = backend
			}
			self.snapshot = snapshot
		}
		backends = self.snapshot
	}
	blobs := backends[clusterId].BlobStore()
	if clusterId == self.store.settings.SegmentClusterId {
		return blobs.SegmentCluster()
	}
	return blobs.FirstCluster()
}

// One cluster's objects in its local backend.
type fakeBlobLocalEngine struct {
	local     *fakeBlobsLocal
	clusterId string
}

func (self *fakeBlobLocalEngine) lookup(ctx context.Context, key string) (*fakeBlob, bool, error) {
	blob, err := readFakeBlobsLocal(ctx, self, func() (*fakeBlob, error) {
		return self.lookupOnce(ctx, key)
	})
	return blob, blob != nil, err
}

// The object at key, nil for none.
func (self *fakeBlobLocalEngine) lookupOnce(ctx context.Context, key string) (*fakeBlob, error) {
	cluster, err := self.local.backend(ctx, self.clusterId)
	if err != nil {
		return nil, err
	}
	object, err := cluster.Get(context.Background(), key)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	body, err := io.ReadAll(object.Body)
	if err != nil {
		return nil, err
	}
	blob := &fakeBlob{body: body, etag: fakeBlobEtag(body), lastModified: object.LastModified}
	if 0 < len(object.Metadata) {
		blob.metadata = maps.Clone(object.Metadata)
	}
	return blob, nil
}

func (self *fakeBlobLocalEngine) store(ctx context.Context, key string, blob *fakeBlob) error {
	return self.run(ctx, func() error {
		return self.storeOnce(ctx, key, blob)
	})
}

func (self *fakeBlobLocalEngine) storeOnce(ctx context.Context, key string, blob *fakeBlob) error {
	cluster, err := self.local.backend(ctx, self.clusterId)
	if err != nil {
		return err
	}
	var options *sidecar.BlobPutOptions
	if 0 < len(blob.metadata) {
		options = &sidecar.BlobPutOptions{Metadata: maps.Clone(blob.metadata)}
	}
	info, err := cluster.Head(context.Background(), key)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		_, err = cluster.PutIfNoneMatch(context.Background(), key, bytes.Clone(blob.body), options)
	case err == nil:
		_, err = cluster.PutIfMatch(context.Background(), key, info.Etag, bytes.Clone(blob.body), options)
	}
	return err
}

func (self *fakeBlobLocalEngine) remove(ctx context.Context, key string) error {
	return self.run(ctx, func() error {
		return self.removeOnce(ctx, key)
	})
}

func (self *fakeBlobLocalEngine) removeOnce(ctx context.Context, key string) error {
	cluster, err := self.local.backend(ctx, self.clusterId)
	if err != nil {
		return err
	}
	return cluster.Delete(context.Background(), key)
}

// Every key the backend holds, in order.
func (self *fakeBlobLocalEngine) keys(ctx context.Context) ([]string, error) {
	return readFakeBlobsLocal(ctx, self, func() ([]string, error) {
		return self.keysOnce(ctx)
	})
}

func (self *fakeBlobLocalEngine) keysOnce(ctx context.Context) ([]string, error) {
	cluster, err := self.local.backend(ctx, self.clusterId)
	if err != nil {
		return nil, err
	}
	keys := []string{}
	after := ""
	for {
		page, more, err := cluster.List(context.Background(), "", after, 1000)
		if err != nil {
			return nil, err
		}
		for _, info := range page {
			keys = append(keys, info.Key)
			after = info.Key
		}
		if !more {
			return keys, nil
		}
	}
}

// Runs one read of the engine's (run). The oracle's that the holder died under, by a purge's crash on its own goroutine,
// say, begins again, and so reads the dead holder's store as every later one does: a check that runs as the holder dies
// finds no fault of the store's. Any other caller's fails as run says.
func readFakeBlobsLocal[R any](ctx context.Context, engine *fakeBlobLocalEngine, read func() (R, error)) (R, error) {
	for {
		process := engine.local.livingProcess()
		// an attempt's own: a crash can leave its goroutine at work after the next one began
		var result R
		err := engine.run(ctx, func() error {
			var err error
			result, err = read()
			return err
		})
		if err == nil {
			return result, nil
		}
		if process == nil || !process.Dead() || !isInspecting(ctx) {
			var none R
			return none, err
		}
	}
}

// The process that has the store, nil while its holder is dead.
func (self *fakeBlobsLocal) livingProcess() *FakeFsProcess {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.process == nil || self.process.Dead() {
		return nil
	}
	return self.process
}

// Runs one call on the backend on a goroutine no actor runs, waited for with the cluster's lock and the caller's baton
// kept: the backend's own barriers pass there without giving the baton up, so a call stays one step of the schedule as
// the in-memory engine's is, and no other actor waits on the lock where the driver cannot see. A crash on the disk
// ends that goroutine: the holder's own request then dies with it, and any other caller's fails as a dead holder's
// connection does.
func (self *fakeBlobLocalEngine) run(ctx context.Context, call func() error) error {
	died := context.Background().Done()
	if process := self.local.livingProcess(); process != nil {
		// a dead holder's store serves the oracle alone, from its snapshot (backend)
		died = process.ctx.Done()
	}
	done := make(chan struct{})
	returned := false
	var err error
	go func() {
		defer close(done)
		err = call()
		returned = true
	}()
	select {
	case <-done:
	case <-died:
		// a crash parks the call's goroutine until the Net ends; one that returned as the holder died is done
		select {
		case <-done:
		default:
			stopIfDead(ctx)
			return ErrLocalStoreDead
		}
	}
	if !returned {
		// the call's goroutine ended at a crash on a disk with no holder's process
		stopIfDead(ctx)
		return ErrLocalStoreDead
	}
	return err
}

// One store's directory on one disk: a holder's island or network store (Net.Store).
type LocalStore struct {
	disk      *FakeFs
	directory string
	clock     Clock
}

// directory is a name on disk with no "/", as the storage service's StorageStoreDirectoryName gives.
func NewLocalStore(disk *FakeFs, directory string, clock Clock) *LocalStore {
	return &LocalStore{disk: disk, directory: directory, clock: clock}
}

func (self *LocalStore) Disk() *FakeFs {
	return self.disk
}

func (self *LocalStore) Directory() string {
	return self.directory
}

// Opens the store as a process of its holder's that lives while ctx does. settings nil takes the defaults.
func (self *LocalStore) Open(ctx context.Context, settings *sidecar.StorageBackendSettings) (*sidecar.StorageBackend, error) {
	return sidecar.OpenStorageBackend(self.disk.Process(ctx), self.directory, self.clock, settings)
}

// Every file under the store's directory, by its path on the disk, in order: for the oracle and CC5 (§22.4).
func (self *LocalStore) Objects() []string {
	return self.disk.Files(self.directory)
}
