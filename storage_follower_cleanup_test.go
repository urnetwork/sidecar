//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A real sealed scratch twin above a memory backend. Inject faults only
// while the synchronous native follower owns an ordinary signed page.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"io"
	"sync/atomic"
	"testing"
)

type storageFollowerFaultBackend struct {
	SidecarStoreBackend
	failOpen, failRemove, blockRemove atomic.Bool
	removes                           atomic.Int64
}

func (self *storageFollowerFaultBackend) Open(name string) (io.ReadCloser, error) {
	if self.failOpen.Swap(false) {
		return nil, ErrSidecarStoreFailed
	}
	return self.SidecarStoreBackend.Open(name)
}

func (self *storageFollowerFaultBackend) Remove(name string) error {
	self.removes.Add(1)
	if self.failRemove.Swap(false) || self.blockRemove.Load() {
		return ErrSidecarStoreFailed
	}
	return self.SidecarStoreBackend.Remove(name)
}

// Check the sealed scratch twin independently of the durable component store.
func requireStorageFollowerScratch(t *testing.T, store SidecarStore, empty bool) int {
	t.Helper()
	if files, err := store.List(blobDirectory); err != nil || len(files) != 0 {
		t.Fatalf("durable store holds %d spill files, %v", len(files), err)
	}
	files, err := scratchStoreOf(store).List(blobDirectory)
	if err != nil || (len(files) == 0) != empty {
		t.Fatalf("scratch holds %d spill files, want empty %t, %v", len(files), empty, err)
	}
	return len(files)
}

// Close a completed page after an earlier failure. Attempt every chunk,
// report both errors, and check the startup sweep if storage stays blocked.
func TestStorageFollowerReleasesClosingPage(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		name := "transient"
		if persistent {
			name = "persistent"
		}
		t.Run(name, func(t *testing.T) {
			pages := newStorageFollowerTestPages(t)
			backend := &storageFollowerFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
			keys := newFakeKeyStore()
			instance, store := scratchTestEnrolledInstance(t, backend, keys)
			pages.projection.scratch = store
			writeStoreFile(t, store, "kept", []byte("durable"))
			page, err := pages.projection.readFollowerProjection(t.Context(), 0)
			if err != nil {
				t.Fatal(err)
			}
			files := requireStorageFollowerScratch(t, store, false)
			backend.removes.Store(0)
			backend.failRemove.Store(true)
			backend.blockRemove.Store(persistent)
			original := errors.New("earlier read failed")
			err = page.finish(original)
			if !errors.Is(err, original) || !errors.Is(err, ErrSidecarStoreFailed) || page.index != nil || page.SignedGenesis != nil {
				t.Fatalf("page release lost the read or removal failure, %v", err)
			}
			if err := page.finish(nil); err != nil {
				t.Fatal(err)
			}
			want := files + 1
			if persistent {
				want = files * 2
			}
			if got := backend.removes.Load(); got != int64(want) {
				t.Errorf("got %d removal attempts for %d files, want %d", got, files, want)
			}
			requireStorageFollowerScratch(t, store, !persistent)
			if persistent {
				backend.blockRemove.Store(false)
				instance.Close()
				reopened := newInstanceOn(t, backend, keys)
				if err := reopened.Unlock(nil); err != nil {
					t.Fatal(err)
				}
				store = storeOf(t, reopened, testNetworkId, evsComponentName)
				requireStorageFollowerScratch(t, store, true)
			}
			requireStoreFile(t, store, "kept", []byte("durable"))
		})
	}
}

// Repeating a valid row makes the temporary values stream spill at least
// one chunk. Its Abort runs both on a complete page and on a truncated one.
func TestStorageFollowerReportsStagingCleanup(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		name := "complete"
		if truncated {
			name = "truncated"
		}
		t.Run(name, func(t *testing.T) {
			pages := newStorageFollowerTestPages(t)
			backend := &storageFollowerFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
			_, store := scratchTestEnrolledInstance(t, backend, newFakeKeyStore())
			pages.projection.scratch = store
			pages.serve(func(page *ConfigProjection) {
				if len(page.Rows) == 0 || len(page.Rows[0]) == 0 {
					t.Error("fixture has no projection rows")
					return
				}
				rows := page.Rows[0]
				for range 1 + blobChunkByteCount/len(rows) {
					page.Rows = append(page.Rows, rows)
				}
			}, truncated)
			client := pages.client()
			backend.failRemove.Store(true)
			err := client.follow(t.Context())
			if !errors.Is(err, ErrSidecarStoreFailed) || (truncated && !errors.Is(err, ErrSidecarApiReply)) ||
				client.State() != nil || client.Fork() != nil || client.floorPin() != nil || pages.world.store.document(t) != nil {
				t.Fatalf("a staging removal error was lost or published a state, %v", err)
			}
			requireStorageFollowerScratch(t, store, true)
			pages.serve(nil, false)
			if err := client.follow(t.Context()); err != nil {
				t.Fatal(err)
			}
			testConfigStatesEqual(t, client.State(), pages.world.net.log.State())
			requireStorageFollowerScratch(t, store, true)
		})
	}
}

// Arm the next actual backend open at the row index or content boundary.
// Both lookups run against the same complete page the holder delivered.
type storageFollowerFaultRows struct {
	configProjectionIndex
	backend *storageFollowerFaultBackend
	content bool
}

func (self storageFollowerFaultRows) OpenRows(digest [sha256.Size]byte) (BlobSource, error) {
	if !self.content {
		self.backend.failOpen.Store(true)
	}
	source, err := self.configProjectionIndex.OpenRows(digest)
	if self.content && err == nil {
		self.backend.failOpen.Store(true)
	}
	return source, err
}

// Only a failure to reread local bytes loses the retained anchor's fork
// classification. Preserve the holder's withheld rows and head refusals.
func TestStorageFollowerRetainedScratchReadIsRetryable(t *testing.T) {
	pages := newStorageFollowerTestPages(t)
	backend := &storageFollowerFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	_, store := scratchTestEnrolledInstance(t, backend, newFakeKeyStore())
	pages.projection.scratch = store
	world := pages.world
	world.joinedNetwork()
	net := world.net
	if verdict := net.fold(net.owner, net.n-1, 3); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = net.log.State().RetentionPoint()
	world.projection.pageCount = len(net.entries)
	world.projection.stateLock.Unlock()
	if world.projection.retainedFrom <= 1 {
		t.Fatal("fixture did not reach retention")
	}
	alarms := 0
	emit := func(event SidecarEvent) {
		if event.Kind == SidecarEventHeadAlarm && event.HeadAlarm == SidecarHeadAlarmFork {
			alarms++
		}
	}
	client := pages.client()
	client.args.Emit = emit
	for _, content := range []bool{false, true} {
		page, err := client.readProjection(t.Context(), 0)
		if err != nil {
			t.Fatal(err)
		}
		page.index = storageFollowerFaultRows{configProjectionIndex: page.index, backend: backend, content: content}
		_, _, err = client.applyProjection(t.Context(), nil, page)
		err = page.finish(err)
		if !errors.Is(err, ErrSidecarStoreFailed) || !errors.Is(err, ErrConfigRowsUnavailable) ||
			errors.Is(err, ErrConfigFork) || alarms != 0 || client.Fork() != nil || client.State() != nil ||
			client.floorPin() != nil || world.store.document(t) != nil {
			t.Errorf("local rows read (content %t) gave %v and %d alarms", content, err, alarms)
		}
		requireStorageFollowerScratch(t, store, true)
	}
	alarms = 0
	pages.serve(func(page *ConfigProjection) { page.Rows = nil }, false)
	if err := client.follow(t.Context()); !errors.Is(err, ErrConfigRowsUnavailable) || !errors.Is(err, ErrConfigFork) ||
		client.Fork() != nil || client.State() != nil || alarms == 0 {
		t.Fatalf("withheld rows changed classification, %v and %d alarms", err, alarms)
	}
	requireStorageFollowerScratch(t, store, true)
	pages.serve(nil, false)
	if err := client.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
	testConfigStatesEqual(t, client.State(), net.log.State())
	requireStorageFollowerScratch(t, store, true)

	// A fresh reader still holds a refusal for a head missing a required record.
	head, err := world.heads.ReadConfigHead(t.Context(), 3, testConfigHeadSha256(3))
	if err != nil {
		t.Fatal(err)
	}
	records, err := head.RecordsIn(0, head.FoldedThrough())
	if err != nil || len(records) < 2 {
		t.Fatalf("test head cannot supply a shorter fold, %v", err)
	}
	short := testConfigHead(t, net, testConfigFoldRecords(records[:len(records)-1]))
	world.heads.stateLock.Lock()
	world.heads.forged = short
	world.heads.stateLock.Unlock()
	world.store = newTestConfigClientStore()
	refused := pages.client()
	alarms = 0
	refused.args.Emit = emit
	if err := refused.follow(t.Context()); !errors.Is(err, ErrConfigFork) ||
		refused.Fork() == nil || refused.State() != nil || alarms == 0 {
		t.Fatalf("anchor refusal changed classification, %v and %d alarms", err, alarms)
	}
	requireStorageFollowerScratch(t, store, true)
}
