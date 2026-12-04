//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestStorageBackendFullDiskDeleteSurvivesRestartAndPowerLoss(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	const key = "seg/a/b/c/d/e/f/g"
	putStorageTestObject(t, storageTestCluster(t, backend), key, "old object")
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	disk.SetDiskByteCount(disk.ByteCount())
	process := disk.Process(t.Context())
	defer process.Kill()
	cluster := storageTestCluster(t, openTestStorage(t, process, nil))
	if _, err := disk.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsRemove + "/" + key, Result: sidecartest.CrashAfterApply,
	}); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		cluster.Delete(t.Context(), key)
	}()
	<-finished
	if !process.Dead() || len(disk.Faults().Unfired()) != 0 {
		t.Fatal("the process did not die immediately after the full-disk remove")
	}
	if _, ok := disk.Durable().Content(storageTestDirectory + "/" + key); !ok {
		t.Fatal("the remove was durable before recovery")
	}

	settings := sidecar.DefaultStorageBackendSettings()
	settings.RecoveryOpenDirectoryCount = 1
	for _, phase := range []string{"after restart", "after power loss"} {
		process := disk.Process(t.Context())
		backend, err := sidecar.OpenStorageBackend(process, storageTestDirectory, nil, settings)
		if err != nil {
			process.Kill()
			t.Fatalf("%s: %v", phase, err)
		}
		cluster := storageTestCluster(t, backend)
		if _, err := cluster.Head(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Fatalf("%s: wanted the removed object to stay absent, got %v", phase, err)
		}
		process.Kill()
		disk.PowerLoss()
	}
}

func TestStorageBackendRecoversIntentsAfterSlotSizeChanges(t *testing.T) {
	slotByteCount := sidecar.DefaultStorageBackendSettings().IntentSlotByteCount
	testStorageBackendIntentRestart(t, slotByteCount, 2*slotByteCount)
}

func TestStorageBackendRecoversPaddedIntentSlots(t *testing.T) {
	const slotByteCount = 128 * 1024
	testStorageBackendIntentRestart(t, slotByteCount, slotByteCount)
}

func testStorageBackendIntentRestart(t *testing.T, beforeSlotByteCount int, afterSlotByteCount int) {
	t.Helper()
	disk := sidecartest.NewFakeFs(nil, nil)
	process := disk.Process(t.Context())
	defer process.Kill()
	hooks := &storageTestHooks{}
	settings := sidecar.DefaultStorageBackendSettings()
	settings.IntentSlotByteCount = beforeSlotByteCount
	opened, err := sidecar.OpenStorageBackend(&storageTestHookFs{StorageFs: process, hooks: hooks}, storageTestDirectory, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opened.Close() })
	cluster := storageTestCluster(t, opened)
	const first = "head/a/a"
	const second = "head/b/b"
	firstEtag := putStorageTestObject(t, cluster, first, "v1")
	secondEtag := putStorageTestObject(t, cluster, second, "v1")

	syncing := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan struct{})
	hooks.arm(sidecartest.FakeFsSyncDirectory, "head/a", func() {
		close(syncing)
		<-release
	})
	defer func() {
		process.Kill()
		close(release)
		<-firstDone
	}()
	var firstErr error
	go func() {
		defer close(firstDone)
		_, firstErr = cluster.PutIfMatch(t.Context(), first, firstEtag, []byte("v2"), nil)
	}()
	select {
	case <-syncing:
	case <-firstDone:
		t.Fatalf("the first slot was released before the second write: %v", firstErr)
	}
	if _, err := disk.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsRename + "/" + second, Result: sidecartest.CrashAfterApply,
	}); err != nil {
		t.Fatal(err)
	}
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		cluster.PutIfMatch(t.Context(), second, secondEtag, []byte("v2"), nil)
	}()
	<-secondDone
	if !process.Dead() || len(disk.Faults().Unfired()) != 0 {
		t.Fatal("the process did not die with both slots occupied")
	}

	settings = sidecar.DefaultStorageBackendSettings()
	settings.IntentSlotByteCount = afterSlotByteCount
	reopened, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	recovered := storageTestCluster(t, reopened)
	wantStorageTestObject(t, recovered, first, "v2")
	wantStorageTestObject(t, recovered, second, "v2")

	disk.PowerLoss()
	restarted := storageTestCluster(t, openTestStorage(t, disk, nil))
	wantStorageTestObject(t, restarted, first, "v2")
	wantStorageTestObject(t, restarted, second, "v2")
}

func TestStorageBackendRetriesRecoveryWhenJournalCannotBeRemoved(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	process := disk.Process(t.Context())
	defer process.Kill()
	cluster := storageTestCluster(t, openTestStorage(t, process, nil))
	putStorageTestObject(t, cluster, "head/a/a", "v1")
	process.Kill()

	if _, err := disk.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsRemove + "/.tmp/commits", Result: sidecartest.FailBeforeApply,
	}); err != nil {
		t.Fatal(err)
	}
	backend, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, nil)
	if backend != nil {
		backend.Close()
	}
	if !errors.Is(err, sidecartest.ErrFakeFsIo) {
		t.Fatalf("open returned %v while the old journal still exists", err)
	}
	cluster = storageTestCluster(t, openTestStorage(t, disk, nil))
	wantStorageTestObject(t, cluster, "head/a/a", "v1")
	putStorageTestObject(t, cluster, "head/a/b", "v2")
}
