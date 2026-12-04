//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a restarted process writes (FS-127, FI-31). A process dies at some step of its writes, and may leave a directory
// that is there and not yet durable. The next process writes into every directory the first one used. Each write it is
// answered must outlive a power cut that comes right after the answer, whatever the first process left half done.

package sidecar_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A key in each directory runStorageCrashWrites uses.
func storageRestartKeys() []string {
	return []string{
		"place/again",
		"head/" + storageTestRepo + "/again",
		"slot/" + storageTestRepo + "/again",
		"pb/2026120318/07/again",
		"pb/2026120318/08/again",
		"seg/" + storageTestRepo + "/again",
		"log/" + storageTestRepo + "/" + storageTestRef + "/again",
	}
}

// Writes each key once, and checks after each answer that a power cut now would keep it.
func writeAgainAfterRestart(disk *sidecartest.FakeFs) error {
	ctx := context.Background()
	process := disk.Process(ctx)
	defer process.Kill()
	backend, err := sidecar.OpenStorageBackend(process, storageTestDirectory, nil, nil)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	for _, key := range storageRestartKeys() {
		body := "written again at " + key
		if _, err := cluster.PutIfNoneMatch(ctx, key, []byte(body), nil); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		content, ok := disk.Durable().Content(storageTestDirectory + "/" + key)
		if !ok || !strings.HasSuffix(string(content), body) {
			return fmt.Errorf("%s was answered and a power cut takes it back", key)
		}
	}
	if err := backend.WriteControl(ctx, "migrate/again", []byte("a record")); err != nil {
		return err
	}
	if _, ok := disk.Durable().Content(storageTestDirectory + "/migrate/again"); !ok {
		return fmt.Errorf("a control file was answered and a power cut takes it back")
	}
	return nil
}

func TestStorageBackendKeepsWhatARestartedProcessWrites(t *testing.T) {
	stepCount := countStorageCrashSteps(t)
	for _, settings := range storageCrashDiskSettings() {
		for _, result := range []sidecartest.FaultResult{sidecartest.CrashBeforeApply, sidecartest.CrashAfterApply} {
			for step := 1; step <= stepCount; step += 1 {
				disk := sidecartest.NewFakeFs(nil, settings)
				if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, Nth: step, Result: result}); err != nil {
					t.Fatal(err)
				}
				crashStorageWrites(disk, newStorageCrashModel())
				if err := writeAgainAfterRestart(disk); err != nil {
					t.Errorf("%s at step %d, names kept %t: %v", result, step, settings.KeepUnsyncedNames, err)
				}
			}
		}
	}
}
