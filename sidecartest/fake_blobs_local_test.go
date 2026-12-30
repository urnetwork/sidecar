// FakeBlobs on the local backend (local_store.go; D-TEST-19): the blob suite unchanged on every cluster, the fault,
// count, dump and delay layer over the disk, a holder's restart and power cut, and Net.Store's directories.

package sidecartest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/blobsuite"
)

func newLocalBlobs(t *testing.T, faults *sidecartest.FaultQueue) (*sidecartest.FakeClock, *sidecartest.FakeBlobs) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := sidecartest.DefaultFakeBlobsSettings()
	settings.Backend = sidecartest.FakeBlobsBackendLocal
	settings.MetadataClusterIds = []string{"meta-1", "meta-2"}
	store := sidecartest.NewFakeBlobs(clock, faults, nil, settings)
	t.Cleanup(store.Close)
	if !store.Local() || store.Disk() == nil {
		t.Fatal("the store is not on the local backend")
	}
	return clock, store
}

func cluster(t *testing.T, store *sidecartest.FakeBlobs, clusterId string) sidecar.BlobCluster {
	t.Helper()
	cluster, err := store.Cluster(clusterId)
	if err != nil {
		t.Fatal(err)
	}
	return cluster
}

func readBlob(t *testing.T, cluster sidecar.BlobCluster, key string) []byte {
	t.Helper()
	object, err := cluster.Get(t.Context(), key)
	if err != nil {
		t.Fatalf("%s: %v", key, err)
	}
	defer object.Body.Close()
	body, err := io.ReadAll(object.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestFakeBlobsConformOnTheLocalBackend(t *testing.T) {
	clock, store := newLocalBlobs(t, nil)
	blobsuite.RunStore(t, store)
	for _, clusterId := range []string{"meta-1", "meta-2", "seg-1"} {
		cluster := cluster(t, store, clusterId)
		settle := blobsuite.DefaultSettle()
		settle.Now = clock.Now
		settle.Delayed = cluster
		blobsuite.Run(t, &blobsuite.Target{Cluster: cluster, Now: clock.Now, Settle: settle})
	}
	if violations := store.Violations(); len(violations) != 0 {
		t.Errorf("the suite's own keys broke a rule: %v", violations)
	}
	// each cluster's objects are files of its own directory, on the one disk
	disk := store.Disk()
	for _, clusterId := range []string{"meta-1", "meta-2", "seg-1"} {
		if files := disk.Files(sidecartest.FakeBlobsDirectory(clusterId)); !slices.Contains(files, sidecartest.FakeBlobsDirectory(clusterId)+"/format") {
			t.Errorf("cluster %s keeps no store: %v", clusterId, files)
		}
	}
}

func TestFakeBlobsKeepTheirFaultLayerOverTheLocalBackend(t *testing.T) {
	faults := sidecartest.NewFaultQueue()
	_, store := newLocalBlobs(t, faults)
	meta := cluster(t, store, "meta-1")
	ctx := t.Context()

	if _, err := faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: "head/a", Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if _, err := meta.PutIfNoneMatch(ctx, "head/a", []byte("one"), nil); err == nil {
		t.Fatal("a write failed before apply answered")
	}
	if _, err := meta.Head(ctx, "head/a"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("a write failed before apply reached the disk: %v", err)
	}

	if _, err := faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: "head/a", Result: sidecartest.ApplyThenDrop}); err != nil {
		t.Fatal(err)
	}
	var unknown *sidecar.BlobUnknownError
	if _, err := meta.PutIfNoneMatch(ctx, "head/a", []byte("one"), nil); !errors.As(err, &unknown) {
		t.Fatalf("a dropped answer: %v", err)
	}
	if body := readBlob(t, meta, "head/a"); !bytes.Equal(body, []byte("one")) {
		t.Fatalf("the dropped write's bytes: %q", body)
	}

	// the ETag is the MD5 of the bytes, as in memory, and a conditional write is judged against the disk
	info, err := meta.Head(ctx, "head/a")
	if err != nil {
		t.Fatal(err)
	}
	if info.Etag != "f97c5d29941bfb1b2fdab0874906ab82" {
		t.Errorf("the ETag %s is not the bytes' MD5", info.Etag)
	}
	if _, err := meta.PutIfMatch(ctx, "head/a", "0000", []byte("two"), nil); !errors.Is(err, sidecar.ErrBlobPrecondition) {
		t.Fatalf("a stale If-Match: %v", err)
	}
	if _, err := meta.PutIfMatch(ctx, "head/a", info.Etag, []byte("two"), &sidecar.BlobPutOptions{Metadata: map[string]string{"k": "v"}}); err != nil {
		t.Fatal(err)
	}
	if info, err := meta.Head(ctx, "head/a"); err != nil || info.Metadata["k"] != "v" {
		t.Fatalf("metadata on the disk: %+v, %v", info, err)
	}
	if count := store.RequestCount("meta-1", sidecartest.FaultOpPut); count != 3 {
		t.Errorf("the store counted %d PUTs it served", count)
	}
	if dump := store.Dump(); !bytes.HasSuffix(dump["meta-1/head/a"], []byte("two")) {
		t.Errorf("the dump: %q", dump["meta-1/head/a"])
	}

	// a key that prefixes another is recorded as in memory
	if _, err := meta.PutIfNoneMatch(ctx, "head/a/b", []byte("x"), nil); err == nil {
		t.Log("the backend took a/b beside a")
	}
	if violations := store.Violations(); len(violations) != 1 || !strings.Contains(violations[0], `"head/a" prefixes key "head/a/b"`) {
		t.Errorf("violations: %v", violations)
	}

	// the disk's own faults reach the backend through the same queue: a sync that fails commits nothing
	if _, err := faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsSync + "/", Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if _, err := meta.PutIfNoneMatch(ctx, "head/c", []byte("three"), nil); !errors.As(err, &unknown) {
		t.Fatalf("a write whose sync failed: %v", err)
	}
	if _, err := meta.Head(ctx, "head/c"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("a write whose sync failed is in the store: %v", err)
	}
	objects, _, err := meta.List(ctx, "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range objects {
		if object.Key == "head/c" {
			t.Fatal("the listing names a write whose sync failed")
		}
	}
}

func TestFakeBlobsOnTheLocalBackendRestartFromTheirDirectoriesAlone(t *testing.T) {
	_, store := newLocalBlobs(t, nil)
	meta := cluster(t, store, "meta-1")
	segments := cluster(t, store, "seg-1")
	ctx := t.Context()
	for _, key := range []string{"head/r", "log/r/0", "place/r"} {
		if _, err := meta.PutIfNoneMatch(ctx, key, []byte(key), nil); err != nil {
			t.Fatal(err)
		}
	}
	checksum := sha(t, "segment")
	if _, err := segments.PutStream(ctx, "seg/s", strings.NewReader("segment"), 7, checksum); err != nil {
		t.Fatal(err)
	}

	// killed: a request reaches no disk, and the oracle reads what a power cut would leave
	store.KillLocal()
	if _, err := meta.PutIfNoneMatch(ctx, "late", []byte("x"), nil); err == nil {
		t.Fatal("a dead holder took a write")
	}
	if _, err := meta.Get(ctx, "head/r"); err == nil {
		t.Fatal("a dead holder answered a read")
	}
	if dump := store.Dump(); len(dump) != 4 {
		t.Fatalf("the oracle's dump of a dead holder: %d objects", len(dump))
	}

	// the disk loses its power too: what was acknowledged was synced, so all of it opens again
	store.Disk().PowerLoss()
	if err := store.ReopenLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.LocalOpenCount() != 2 {
		t.Errorf("opened %d times", store.LocalOpenCount())
	}
	objects, _, err := meta.List(ctx, "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, object := range objects {
		keys = append(keys, object.Key)
	}
	if !slices.Equal(keys, []string{"head/r", "log/r/0", "place/r"}) {
		t.Fatalf("the restarted holder lists %v", keys)
	}
	if body := readBlob(t, segments, "seg/s"); string(body) != "segment" {
		t.Fatalf("the segment after a power cut: %q", body)
	}

	// a second process opening a cluster's directory while the holder runs is refused
	if _, err := sidecar.OpenStorageBackend(store.Disk().Process(context.Background()), sidecartest.FakeBlobsDirectory("meta-1"), nil, nil); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("a second opener: %v", err)
	}
}

// The holder can die under a read of the oracle's, as a purge's crash on its own goroutine does while a check runs: the
// read answers from the dead holder's store as one that began after the death does, wherever in the read the death
// came and whether or not the holder is an actor, whose goroutines stop with it. A client's read fails.
func TestFakeBlobsOnTheLocalBackendAnswerTheOracleAsTheHolderDies(t *testing.T) {
	inspect := sidecartest.InspectContext(t.Context())
	for _, isActor := range []bool{false, true} {
		diedCount := 0
		// until a List and a Get are over before their nth read of the disk
		for nth, died := 1, true; died; nth += 1 {
			clock, store := newLocalBlobs(t, nil)
			meta := cluster(t, store, "meta-1")
			kill := store.KillLocal
			if isActor {
				driver := sidecartest.NewBarrierDriver(nil)
				t.Cleanup(driver.Close)
				holder := sidecartest.NewActorTable(clock, driver).Actor(context.Background(), "H")
				kill = holder.Kill
				if err := store.ReopenLocal(holder.Context()); err != nil {
					t.Fatal(err)
				}
			}
			for _, key := range []string{"head/a", "head/b"} {
				if _, err := meta.PutIfNoneMatch(context.Background(), key, []byte(key), nil); err != nil {
					t.Fatal(err)
				}
			}
			died = false
			store.Disk().AtRead(nth, func() {
				died = true
				kill()
			})
			objects, _, err := meta.List(inspect, "head/", "", 10)
			if err != nil || len(objects) != 2 {
				t.Fatalf("actor %t: the oracle's list, the holder dying at its read %d: %d objects, %v", isActor, nth, len(objects), err)
			}
			object, err := meta.Get(inspect, "head/a")
			if err != nil {
				t.Fatalf("actor %t: the oracle's read, the holder dying at its read %d: %v", isActor, nth, err)
			}
			if body, err := io.ReadAll(object.Body); err != nil || string(body) != "head/a" {
				t.Fatalf("actor %t: the oracle read %q, %v", isActor, body, err)
			}
			if died {
				diedCount += 1
				if _, err := meta.Get(t.Context(), "head/a"); err == nil {
					t.Fatal("a dead holder answered a read")
				}
			}
		}
		if diedCount < 3 {
			t.Fatalf("actor %t: the holder died under %d reads of the disk", isActor, diedCount)
		}
	}

	_, store := newLocalBlobs(t, nil)
	meta := cluster(t, store, "meta-1")
	if _, err := meta.PutIfNoneMatch(t.Context(), "head/a", []byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	store.Disk().AtRead(1, store.KillLocal)
	if _, err := meta.Get(t.Context(), "head/a"); err == nil {
		t.Fatal("a client's read was answered by a holder that died under it")
	}
}

// A crash at a rename: the holder dies with the write half done, and its restart serves the old object or the new one,
// whole.
func TestFakeBlobsOnTheLocalBackendCrashAtARename(t *testing.T) {
	faults := sidecartest.NewFaultQueue()
	_, store := newLocalBlobs(t, faults)
	meta := cluster(t, store, "meta-1")
	ctx := t.Context()
	etag, err := meta.PutIfNoneMatch(ctx, "head/r", []byte("v1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []sidecartest.FaultResult{sidecartest.CrashBeforeApply, sidecartest.CrashAfterApply, sidecartest.PowerLoss} {
		if _, err := faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsRename + "/", Result: result}); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = meta.PutIfMatch(ctx, "head/r", etag, []byte("v2 "+result.String()), nil)
		}()
		<-done
		if err := store.ReopenLocal(context.Background()); err != nil {
			t.Fatal(err)
		}
		body := readBlob(t, meta, "head/r")
		if !bytes.Equal(body, []byte("v1")) && !bytes.HasPrefix(body, []byte("v2 ")) {
			t.Fatalf("%s: the head after the restart: %q", result, body)
		}
		info, err := meta.Head(ctx, "head/r")
		if err != nil {
			t.Fatal(err)
		}
		etag = info.Etag
	}
}

func TestStoreBackendFromTheEnvironment(t *testing.T) {
	t.Setenv(sidecartest.StoreBackendEnv, "local")
	if backend := sidecartest.DefaultFakeBlobsSettings().Backend; backend != sidecartest.FakeBlobsBackendLocal {
		t.Errorf("local in the environment: %s", backend)
	}
	t.Setenv(sidecartest.StoreBackendEnv, "")
	if backend := sidecartest.DefaultFakeBlobsSettings().Backend; backend != sidecartest.FakeBlobsBackendMemory {
		t.Errorf("unset: %s", backend)
	}
}

func TestNetStoreIsTheHoldersOwnDirectory(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	holder := &sidecartest.TestSidecar{Name: "H"}
	store := net.Store(holder)
	if net.Store(holder) != store {
		t.Fatal("a second ask gave another store")
	}
	if other := net.Store(&sidecartest.TestSidecar{Name: "P"}); other == store || other.Disk() == store.Disk() {
		t.Fatal("two holders share a store")
	}
	backend, err := store.Open(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(t.Context(), "repo/r", []byte("sealed"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(t.Context(), nil); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("a second opener: %v", err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	objects := store.Objects()
	if !slices.ContainsFunc(objects, func(name string) bool {
		return strings.HasPrefix(name, store.Directory()+"/") && strings.Contains(name, "repo")
	}) {
		t.Errorf("the store's files: %v", objects)
	}
}

func sha(t *testing.T, body string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	return sum[:]
}
