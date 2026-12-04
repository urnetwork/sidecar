//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend under a fault schedule (§22.8's determinism row): actors run one at a time, and one that waits for a
// key another holds must hand its turn on, or the schedule stalls. StorageBackendSettings.Blocking is how it does.

package sidecar_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Three actors replace one head from one version, under seeds that move the turn at each barrier, so one is often stopped
// while it holds the key. One wins, the others meet its version, and no actor ever stalls.
func TestStorageBackendHandsItsTurnOnWhileItWaits(t *testing.T) {
	waitCount := 0
	for seed := int64(1); seed <= 10; seed += 1 {
		driver := sidecartest.NewBarrierDriver(nil)
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		table := sidecartest.NewActorTable(clock, driver)
		settings := sidecar.DefaultStorageBackendSettings()
		settings.Blocking = func(wait func()) {
			waitCount += 1
			driver.Blocking(wait)
		}
		backend, err := sidecar.OpenStorageBackend(sidecartest.NewFakeFs(nil, nil), storageTestDirectory, clock, settings)
		if err != nil {
			t.Fatal(err)
		}
		cluster := storageTestCluster(t, backend)
		etag := putStorageTestObject(t, cluster, "head/a/b", "v0")

		driver.SetSeed(seed)
		sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: driver.Hit})
		runs := []*sidecartest.ActorRun{}
		for index := range 3 {
			body := fmt.Sprint("v1 of writer ", index)
			runs = append(runs, driver.Start(table.Actor(t.Context(), fmt.Sprint("writer", index)), func() error {
				_, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte(body), nil)
				return err
			}))
		}
		err = driver.Settle(t.Context())
		sidecar.SetTestHooks(nil)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		wins := 0
		for _, run := range runs {
			<-run.Ended()
			switch {
			case run.Err() == nil:
				wins += 1
			case !errors.Is(run.Err(), sidecar.ErrBlobPrecondition):
				t.Errorf("seed %d: %v", seed, run.Err())
			}
		}
		if wins != 1 {
			t.Errorf("seed %d: %d winners", seed, wins)
		}
		for _, event := range driver.Trace() {
			if event.Kind == sidecartest.BarrierStalled {
				t.Errorf("seed %d: %s stalled", seed, event.Actor)
			}
		}
		for _, violation := range driver.Violations() {
			t.Errorf("seed %d: %s", seed, violation)
		}
		driver.Close()
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	}
	if waitCount == 0 {
		t.Error("no seed stopped a writer while it held the key: the test proves nothing")
	}
}
