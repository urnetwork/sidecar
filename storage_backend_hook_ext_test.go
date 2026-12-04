//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend's order in time (§11.13.1's backend row, §19.6's deadline and settle rules): a request judged by its
// deadline where the store takes its key and again where it lands, a key held past a request's time, a LIST and the
// writes under it waiting for each other, and requests on other keys waiting for none of them. A test steps in on a
// step of the disk, and where requests wait it runs in a synctest bubble, so every order is forced and none slept for.

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The steps a test may step in on beside FakeFs's own.
const (
	storageTestLstat          = "lstat"
	storageTestList           = "list"
	storageTestDirectoryBatch = "directory batch"
	storageTestOpenFile       = "open file"
)

// What a test does at one step of a disk, the next of its kind, before the disk takes it.
type storageTestHooks struct {
	stateLock sync.Mutex
	step      string
	prefix    string
	meet      func()
}

// The next step of this kind on a name that begins with prefix runs meet first.
func (self *storageTestHooks) arm(step string, prefix string, meet func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.step, self.prefix, self.meet = step, prefix, meet
}

func (self *storageTestHooks) before(step string, name string) {
	meet := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.meet == nil || step != self.step || !strings.HasPrefix(name, self.prefix) {
			return nil
		}
		meet := self.meet
		self.meet = nil
		return meet
	}()
	if meet != nil {
		meet()
	}
}

// A fake disk with hooks on its steps.
type storageTestHookFs struct {
	sidecar.StorageFs
	hooks *storageTestHooks
}

func (self *storageTestHookFs) OpenStorageRoot(directory string) (sidecar.StorageRoot, error) {
	root, err := self.StorageFs.OpenStorageRoot(directory)
	if err != nil {
		return nil, err
	}
	return &storageTestHookRoot{StorageRoot: root, hooks: self.hooks}, nil
}

type storageTestHookRoot struct {
	sidecar.StorageRoot
	hooks *storageTestHooks
}

func (self *storageTestHookRoot) Lstat(name string) (sidecar.StorageFileInfo, error) {
	self.hooks.before(storageTestLstat, name)
	return self.StorageRoot.Lstat(name)
}

func (self *storageTestHookRoot) OpenFile(name string) (sidecar.StorageFile, error) {
	self.hooks.before(storageTestOpenFile, name)
	return self.StorageRoot.OpenFile(name)
}

func (self *storageTestHookRoot) CreateFile(name string) (sidecar.StorageFile, error) {
	self.hooks.before(sidecartest.FakeFsCreate, name)
	return self.StorageRoot.CreateFile(name)
}

func (self *storageTestHookRoot) Rename(oldName string, newName string) error {
	self.hooks.before(sidecartest.FakeFsRename, newName)
	return self.StorageRoot.Rename(oldName, newName)
}

func (self *storageTestHookRoot) Remove(name string) error {
	self.hooks.before(sidecartest.FakeFsRemove, name)
	return self.StorageRoot.Remove(name)
}

func (self *storageTestHookRoot) RemoveDirectory(name string) error {
	self.hooks.before(sidecartest.FakeFsRemoveDirectory, name)
	return self.StorageRoot.RemoveDirectory(name)
}

func (self *storageTestHookRoot) SyncDirectory(name string) error {
	self.hooks.before(sidecartest.FakeFsSyncDirectory, name)
	return self.StorageRoot.SyncDirectory(name)
}

func (self *storageTestHookRoot) OpenDirectory(name string) (sidecar.StorageDirectory, error) {
	self.hooks.before(storageTestList, name)
	directory, err := self.StorageRoot.OpenDirectory(name)
	if err != nil {
		return nil, err
	}
	return &storageTestHookDirectory{StorageDirectory: directory, name: name, hooks: self.hooks}, nil
}

type storageTestHookDirectory struct {
	sidecar.StorageDirectory
	name  string
	hooks *storageTestHooks
}

func (self *storageTestHookDirectory) Next(count int) ([]sidecar.StorageDirectoryEntry, error) {
	entries, err := self.StorageDirectory.Next(count)
	if len(entries) != 0 {
		self.hooks.before(storageTestDirectoryBatch, self.name)
	}
	return entries, err
}

// A store on a fake disk and clock, with hooks on the disk's steps.
type storageTestHooked struct {
	disk    *sidecartest.FakeFs
	clock   *sidecartest.FakeClock
	hooks   *storageTestHooks
	backend *sidecar.StorageBackend
	cluster sidecar.BlobCluster
}

func openHookedStorage(t *testing.T) *storageTestHooked {
	t.Helper()
	hooked := &storageTestHooked{
		disk:  sidecartest.NewFakeFs(nil, nil),
		clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		hooks: &storageTestHooks{},
	}
	hooked.backend = openTestStorage(t, &storageTestHookFs{StorageFs: hooked.disk, hooks: hooked.hooks}, hooked.clock)
	hooked.cluster = storageTestCluster(t, hooked.backend)
	return hooked
}

// §19.6: a write or a delete whose deadline passes while it works lands nothing, and its answer is unknown. One a
// millisecond inside its deadline lands.
func TestStorageBackendLandsNothingPastItsDeadline(t *testing.T) {
	ctxBy := func(deadline time.Duration) context.Context {
		return sidecar.WithBlobDeadline(context.Background(), sidecartest.DefaultClockStart().Add(deadline))
	}
	for what, c := range map[string]struct {
		// the step the disk is slow at
		step   string
		prefix string
		// the write's deadline past its start
		deadline time.Duration
		write    func(cluster sidecar.BlobCluster, etag string) error
	}{
		"replace": {step: sidecartest.FakeFsCreate, prefix: ".tmp/head-", deadline: 10 * time.Second, write: func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfMatch(context.Background(), "head/a/b", etag, []byte("v2"), nil)
			return err
		}},
		"create": {step: sidecartest.FakeFsCreate, prefix: ".tmp/slot-", deadline: 10 * time.Second, write: func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfNoneMatch(context.Background(), "slot/a/b", []byte("v1"), nil)
			return err
		}},
		// a caller's later deadline never lengthens a request
		"later": {step: sidecartest.FakeFsCreate, prefix: ".tmp/slot-", deadline: 10 * time.Second, write: func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfNoneMatch(ctxBy(15*time.Second), "slot/a/b", []byte("v1"), nil)
			return err
		}},
		// and its sooner one, as a marker's collection sends, shortens it
		"sooner": {step: sidecartest.FakeFsCreate, prefix: ".tmp/slot-", deadline: 1 * time.Second, write: func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfNoneMatch(ctxBy(1*time.Second), "slot/a/b", []byte("v1"), nil)
			return err
		}},
		"delete": {step: storageTestLstat, prefix: "head/a/b", deadline: 10 * time.Second, write: func(cluster sidecar.BlobCluster, etag string) error {
			return cluster.Delete(context.Background(), "head/a/b")
		}},
	} {
		for _, isLate := range []bool{true, false} {
			hooked := openHookedStorage(t)
			etag := putStorageTestObject(t, hooked.cluster, "head/a/b", "v1")
			before := storageTestFiles(hooked.disk)
			slowness := c.deadline
			if !isLate {
				slowness -= time.Millisecond
			}
			hooked.hooks.arm(c.step, c.prefix, func() { hooked.clock.Advance(slowness) })
			err := c.write(hooked.cluster, etag)
			if !isLate {
				if err != nil {
					t.Errorf("%s in time: %v", what, err)
				}
				continue
			}
			var unknown *sidecar.BlobUnknownError
			if !errors.As(err, &unknown) {
				t.Errorf("%s: %v, want an unknown outcome", what, err)
			}
			if got := storageTestFiles(hooked.disk); !slices.Equal(got, before) {
				t.Errorf("%s: files %q, want %q", what, got, before)
			}
			wantStorageTestObject(t, hooked.cluster, "head/a/b", "v1")
		}
	}
}

// A stream has no deadline while its body comes, however long that takes, and 40 s to land from its last byte.
func TestStorageBackendLandsAStreamWithinItsTime(t *testing.T) {
	sum := sha256.Sum256([]byte("a segment"))
	for _, isLate := range []bool{true, false} {
		hooked := openHookedStorage(t)
		slowness := 40 * time.Second
		if !isLate {
			slowness -= time.Millisecond
		}
		isLast := false
		body := storageTestReaderFunc(func(p []byte) (int, error) {
			if isLast {
				return 0, errors.New("read past the end")
			}
			// an hour a byte, and then the disk's own slowness, met where the store takes the key
			hooked.clock.Advance(time.Hour)
			isLast = true
			hooked.hooks.arm(storageTestLstat, "seg/a/b", func() { hooked.clock.Advance(slowness) })
			return copy(p, "a segment"), nil
		})
		_, err := hooked.cluster.PutStream(t.Context(), "seg/a/b", &storageTestLimitedReader{reader: body, remaining: 9}, 9, sum[:])
		if !isLate {
			if err != nil {
				t.Fatalf("in time: %v", err)
			}
			wantStorageTestObject(t, hooked.cluster, "seg/a/b", "a segment")
			info, err := hooked.cluster.Head(t.Context(), "seg/a/b")
			if err != nil || !info.LastModified.Equal(hooked.clock.Now()) {
				t.Fatalf("LastModified %v, %v, want when it landed, %v", info, err, hooked.clock.Now())
			}
			continue
		}
		wantStorageTestUnknown(t, "late", err, nil)
		if got := storageTestFiles(hooked.disk); len(got) != 0 {
			t.Fatalf("files %q", got)
		}
	}
}

// A reader that ends after remaining bytes, as an HTTP body does.
type storageTestLimitedReader struct {
	reader    storageTestReaderFunc
	remaining int
}

func (self *storageTestLimitedReader) Read(p []byte) (int, error) {
	if self.remaining == 0 {
		return 0, io.EOF
	}
	count, err := self.reader(p[:min(len(p), self.remaining)])
	self.remaining -= count
	return count, err
}

// D-OPS-20's settle rule: a write that has not landed keeps its key, so no later request on the key is served before
// it. One that waits its whole time answers held, having done nothing; other keys wait for nothing.
func TestStorageBackendKeepsItsKeyUntilAWriteLands(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := openHookedStorage(t)
		etag := putStorageTestObject(t, hooked.cluster, "head/a/b", "v1")
		landing := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsRename, "head/a/b", func() { <-landing })
		landed := make(chan error, 1)
		go func() {
			_, err := hooked.cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
			landed <- err
		}()
		synctest.Wait()

		// every kind of request on the key waits
		waited := make(chan error, 8)
		ctx, cancel := context.WithCancel(t.Context())
		calls := []func(ctx context.Context) error{
			func(ctx context.Context) error {
				_, err := hooked.cluster.PutIfMatch(ctx, "head/a/b", etag, []byte("v3"), nil)
				return err
			},
			func(ctx context.Context) error {
				_, err := hooked.cluster.PutIfNoneMatch(ctx, "head/a/b", []byte("v3"), nil)
				return err
			},
			func(ctx context.Context) error { return hooked.cluster.Delete(ctx, "head/a/b") },
			func(ctx context.Context) error {
				_, err := readStorageTestObject(ctx, hooked.cluster, "head/a/b")
				return err
			},
			func(ctx context.Context) error {
				_, err := hooked.cluster.Head(ctx, "head/a/b")
				return err
			},
			func(ctx context.Context) error {
				_, _, err := hooked.cluster.List(ctx, "head/a/", "", 1)
				return err
			},
		}
		for _, call := range calls {
			go func() { waited <- call(t.Context()) }()
			go func() { waited <- call(ctx) }()
		}
		synctest.Wait()
		if len(waited) != 0 {
			t.Fatalf("a request on a held key was served: %v", <-waited)
		}
		// other keys are free, and other lists
		putStorageTestObject(t, hooked.cluster, "head/b/b", "v1")
		wantStorageTestObject(t, hooked.cluster, "head/b/b", "v1")
		if got := storageTestKeys(t, hooked.cluster, "head/b/"); !slices.Equal(got, []string{"head/b/b"}) {
			t.Fatalf("listed %q", got)
		}

		// a caller that gives up stops waiting, its outcome unknown if it wrote
		cancel()
		synctest.Wait()
		for range calls {
			if err := <-waited; !errors.Is(err, context.Canceled) {
				t.Fatalf("a cancelled request: %v", err)
			}
		}
		// the rest wait out their time
		hooked.clock.Advance(10 * time.Second)
		synctest.Wait()
		for range calls {
			if err := <-waited; !errors.Is(err, sidecar.ErrBlobHeld) {
				t.Fatalf("a request past its wait: %v", err)
			}
		}
		// the write that held the key passed its own deadline meanwhile, but its rename was already under way
		close(landing)
		if err := <-landed; err != nil {
			t.Fatal(err)
		}
		wantStorageTestObject(t, hooked.cluster, "head/a/b", "v2")
	})
}

// A request that waits for its key less than its time is served after the write it waited for, and sees it.
func TestStorageBackendServesInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := openHookedStorage(t)
		etag := putStorageTestObject(t, hooked.cluster, "head/a/b", "v1")
		landing := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsRename, "head/a/b", func() { <-landing })
		landed := make(chan error, 1)
		go func() {
			_, err := hooked.cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
			landed <- err
		}()
		synctest.Wait()
		// a second writer from the same version, and then a reader: the reader is not let past the writer
		second := make(chan error, 1)
		go func() {
			_, err := hooked.cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v3"), nil)
			second <- err
		}()
		synctest.Wait()
		read := make(chan string, 1)
		go func() {
			body, err := readStorageTestObject(t.Context(), hooked.cluster, "head/a/b")
			if err != nil {
				t.Error(err)
			}
			read <- body
		}()
		synctest.Wait()
		if len(second) != 0 || len(read) != 0 {
			t.Fatal("a request was served before the write it came after")
		}
		hooked.clock.Advance(9 * time.Second)
		close(landing)
		if err := <-landed; err != nil {
			t.Fatal(err)
		}
		if err := <-second; !errors.Is(err, sidecar.ErrBlobPrecondition) {
			t.Fatalf("a replace of a version that was replaced: %v", err)
		}
		if body := <-read; body != "v2" {
			t.Fatalf("read %q", body)
		}
	})
}

// §11.13.1: a LIST waits out the writes in flight under its prefix, sees them, and holds back the ones that come while
// it walks; lists of other prefixes and reads of any key go on.
func TestStorageBackendListsAndWritesWaitForEachOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := openHookedStorage(t)
		putStorageTestObject(t, hooked.cluster, "pb/a/1", "one")
		putStorageTestObject(t, hooked.cluster, "pb/b/1", "one")
		type listing struct {
			keys []string
			err  error
		}
		listed := make(chan *listing, 1)
		list := func(prefix string) {
			objects, _, err := hooked.cluster.List(t.Context(), prefix, "", 100)
			result := &listing{err: err}
			for _, object := range objects {
				result.keys = append(result.keys, object.Key)
			}
			listed <- result
		}

		// a create and a delete not yet landed
		landing := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsRename, "pb/a/2", func() { <-landing })
		written := make(chan error, 2)
		go func() {
			_, err := hooked.cluster.PutIfNoneMatch(t.Context(), "pb/a/2", []byte("two"), nil)
			written <- err
		}()
		synctest.Wait()
		go list("pb/a/")
		synctest.Wait()
		if len(listed) != 0 {
			t.Fatalf("a list past a write under it: %+v", <-listed)
		}
		if got := storageTestKeys(t, hooked.cluster, "pb/b/"); !slices.Equal(got, []string{"pb/b/1"}) {
			t.Fatalf("a list beside it: %q", got)
		}
		wantStorageTestObject(t, hooked.cluster, "pb/a/1", "one")

		// the list came before this write, so the write waits for it
		walking := make(chan struct{})
		go func() { written <- hooked.cluster.Delete(t.Context(), "pb/a/1") }()
		synctest.Wait()
		hooked.hooks.arm(storageTestList, "pb/a", func() { <-walking })
		close(landing)
		synctest.Wait()
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		if len(written) != 0 || len(listed) != 0 {
			t.Fatal("a delete landed under a list, or the list ended, while it walked")
		}
		// a read shares the list's scope; one of the key the delete waits for would wait behind it
		wantStorageTestObject(t, hooked.cluster, "pb/a/2", "two")
		putStorageTestObject(t, hooked.cluster, "pb/b/2", "two")
		close(walking)
		if result := <-listed; result.err != nil || !slices.Equal(result.keys, []string{"pb/a/1", "pb/a/2"}) {
			t.Fatalf("listed %q, %v", result.keys, result.err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		if got := storageTestKeys(t, hooked.cluster, "pb/a/"); !slices.Equal(got, []string{"pb/a/2"}) {
			t.Fatalf("after the delete: %q", got)
		}
	})
}

// Two deletes of one directory's last two files: the first is removing the directory, held before it does, as the
// second goes to remove the last file. The second waits for that removal to fail, so it never finds its directory gone
// under the sync that makes it durable.
func TestStorageBackendDeletesTheLastTwoFilesOfADirectoryAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := openHookedStorage(t)
		putStorageTestObject(t, hooked.cluster, "pb/a/1", "one")
		putStorageTestObject(t, hooked.cluster, "pb/a/2", "two")
		pruning := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsRemoveDirectory, "pb/a", func() { <-pruning })
		deleted := make(chan error, 2)
		go func() { deleted <- hooked.cluster.Delete(t.Context(), "pb/a/1") }()
		synctest.Wait()
		// where the second does not wait, it empties the directory and stops short of the sync
		syncing := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsSyncDirectory, "pb/a", func() { <-syncing })
		go func() { deleted <- hooked.cluster.Delete(t.Context(), "pb/a/2") }()
		synctest.Wait()
		close(pruning)
		synctest.Wait()
		close(syncing)
		for range 2 {
			if err := <-deleted; err != nil {
				t.Fatal(err)
			}
		}
		if err := hooked.backend.Failure(); err != nil {
			t.Fatal(err)
		}
		if got := storageTestFiles(hooked.disk); len(got) != 0 {
			t.Fatalf("files %q", got)
		}
	})
}

// Close waits for what is landing, refuses what waits behind it, and leaves the landed write whole.
func TestStorageBackendClosesAfterWhatIsLanding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := openHookedStorage(t)
		etag := putStorageTestObject(t, hooked.cluster, "head/a/b", "v1")
		landing := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsRename, "head/a/b", func() { <-landing })
		landed := make(chan error, 1)
		go func() {
			_, err := hooked.cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
			landed <- err
		}()
		synctest.Wait()
		waited := make(chan error, 1)
		go func() {
			_, err := hooked.cluster.Head(t.Context(), "head/a/b")
			waited <- err
		}()
		synctest.Wait()
		closed := make(chan error, 1)
		go func() { closed <- hooked.backend.Close() }()
		synctest.Wait()
		if err := <-waited; !errors.Is(err, sidecar.ErrStorageClosed) {
			t.Fatalf("a request behind it: %v", err)
		}
		if len(closed) != 0 {
			t.Fatal("closed before the write landed")
		}
		close(landing)
		if err := <-landed; err != nil {
			t.Fatal(err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		wantStorageTestObject(t, storageTestCluster(t, openTestStorage(t, hooked.disk, nil)), "head/a/b", "v2")
	})
}

// A cancellation from the disk's first directory batch ends both listing routes before reading any object headers.
func TestStorageBackendListCancelsDuringADirectoryBatch(t *testing.T) {
	for _, list := range []string{"cluster", "export"} {
		t.Run(list, func(t *testing.T) {
			hooked := openHookedStorage(t)
			const key = "head/a/a"
			putStorageTestObject(t, hooked.cluster, key, "a head")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			didCancel := false
			hooked.hooks.arm(storageTestDirectoryBatch, "head/a", func() {
				didCancel = true
				cancel()
				hooked.hooks.arm(storageTestOpenFile, "head/a/", func() {
					t.Error("opened an object after cancellation")
				})
			})
			var err error
			if list == "cluster" {
				var objects []*sidecar.BlobInfo
				var more bool
				objects, more, err = hooked.cluster.List(ctx, "head/a/", "", 10)
				if len(objects) != 0 || more {
					t.Errorf("cancelled list returned %v, more %t", objects, more)
				}
			} else {
				var objects []*sidecar.StorageObject
				var more bool
				objects, more, err = hooked.backend.ListObjects(ctx, "", 10)
				if len(objects) != 0 || more {
					t.Errorf("cancelled export returned %v, more %t", objects, more)
				}
			}
			if !didCancel || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled in batch %t, list returned %v", didCancel, err)
			}
		})
	}
}
