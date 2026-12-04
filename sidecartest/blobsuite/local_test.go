// The suite, unchanged, on evs's local backend (§11.13.1, §22.4, D-TEST-19; owner decision 816): both of its clusters
// over T2's fake disk, and the metadata cluster, whose code the segment cluster shares, over a real directory of this
// system's, where every write flushes the drive.

package blobsuite

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The suite on clusterIds' clusters of a store opened on storageFs, reading clock.
func runLocal(t *testing.T, storageFs sidecar.StorageFs, clock sidecar.Clock, clockTolerance time.Duration, clusterIds ...string) {
	t.Helper()
	backend, err := sidecar.OpenStorageBackend(storageFs, "network", clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	})
	store := backend.BlobStore()
	RunStore(t, store)
	for _, clusterId := range clusterIds {
		cluster, err := store.Cluster(clusterId)
		if err != nil {
			t.Fatal(err)
		}
		Run(t, &Target{
			Cluster:        cluster,
			Now:            clock.Now,
			ClockTolerance: clockTolerance,
			Settle:         newTestSettle(clock.Now, cluster),
		})
	}
	// every case cleaned up after itself, and the store left nothing of theirs behind
	objects, more, err := backend.ListObjects(t.Context(), "", 10)
	if err != nil || more || len(objects) != 0 {
		t.Errorf("after the suite: %d objects, more %t, %v", len(objects), more, err)
	}
	if byteCount, _ := backend.ByteCount(); byteCount != 0 {
		t.Errorf("after the suite the store counts %d bytes", byteCount)
	}
}

func TestLocalBackendConformsOnAFakeDisk(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	runLocal(t, disk, clock, 0, sidecar.StorageMetadataClusterId, sidecar.StorageSegmentClusterId)
	// what is left is the store's own: no temp file, no empty directory
	for _, file := range disk.Files("network") {
		switch file {
		case "network/format", "network/lock", "network/.tmp/commits", "network/.tmp/intent-layout":
		default:
			t.Errorf("left behind: %s", file)
		}
	}
}

// On a real disk LastModified is whole ms of the store's clock, which the suite reads between.
func TestLocalBackendConformsOnThisSystemsDisk(t *testing.T) {
	storageFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if errors.Is(err, sidecar.ErrStorageUnsupported) {
		t.Skip("this system holds no local store")
	}
	if err != nil {
		t.Fatal(err)
	}
	runLocal(t, storageFs, sidecar.RealClock{}, 1*time.Millisecond, sidecar.StorageMetadataClusterId)
}
