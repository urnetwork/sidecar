//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What waits behind a directory sync that fails (storage-plan-store-layout-files, QD-1574). A write has taken its key's
// name and is syncing the directory while other requests wait for the key. The sync fails, so the store has failed, and
// none of them is served what may not outlive a power cut.

package sidecar_test

import (
	"errors"
	"testing"
	"testing/synctest"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestStorageBackendFailsWhatWaitsBehindAFailedSync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := openHookedStorage(t)
		etag := putStorageTestObject(t, hooked.cluster, "head/a/b", "v1")
		syncing := make(chan struct{})
		hooked.hooks.arm(sidecartest.FakeFsSyncDirectory, "head/a", func() { <-syncing })
		landed := make(chan error, 1)
		go func() {
			_, err := hooked.cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
			landed <- err
		}()
		synctest.Wait()

		// the name is the new one already, for a process that looked past the store
		content, _ := hooked.disk.Content(storageTestDirectory + "/head/a/b")
		if len(content) == 0 || string(content[len(content)-2:]) != "v2" {
			t.Fatal("the rename has not happened")
		}
		calls := []func() error{
			func() error {
				_, err := readStorageTestObject(t.Context(), hooked.cluster, "head/a/b")
				return err
			},
			func() error {
				_, err := hooked.cluster.Head(t.Context(), "head/a/b")
				return err
			},
			func() error {
				_, err := hooked.cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v3"), nil)
				return err
			},
			func() error { return hooked.cluster.Delete(t.Context(), "head/a/b") },
			func() error {
				_, _, err := hooked.cluster.List(t.Context(), "head/", "", 1)
				return err
			},
		}
		waited := make(chan error, len(calls))
		for _, call := range calls {
			go func() { waited <- call() }()
		}
		synctest.Wait()
		if len(waited) != 0 {
			t.Fatalf("a request on a key not yet durable was served: %v", <-waited)
		}

		if _, err := hooked.disk.Faults().Add(&sidecartest.FaultPlan{
			Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsSyncDirectory + "/head/a", Result: sidecartest.FailBeforeApply,
		}); err != nil {
			t.Fatal(err)
		}
		close(syncing)
		wantStorageTestUnknown(t, "the write", <-landed, sidecartest.ErrFakeFsIo)
		for range calls {
			if err := <-waited; !errors.Is(err, sidecar.ErrStorageFailed) {
				t.Errorf("a request that waited: %v", err)
			}
		}
	})
}
