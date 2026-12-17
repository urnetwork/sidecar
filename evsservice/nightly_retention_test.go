package evsservice

// The count the hosted store's storage charge and its retention reserve read (DESIGN-SECOND-PASS.md §48.11's "The
// retention reserve": "the network's held bytes, live and retained, as evs's count reports them", retained bytes at
// full price, Q-TIER-30; tier-storage-retention-reserve). network_quota_state's stored count is the nightly pass's, moved
// between nights by usage batches (§20.7), so the reserve follows a retained byte for exactly as long as the pass still
// lists it, and lets it go at the first night that no longer does. A preservation hold's bytes leave the count at their
// move to held (TestNightlyPassCountsAHeldDropAsDeleted, owner decision 184, Q-TIER-35).

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An upload no push adopts (owner decision 203, §48.11's table: 49 to 75 hours) counts at full price every night it is
// stored: at 25 h, at 49 h a minute short of its bound, and on the night orphan GC deletes it, whose count is read before
// its GC. The next night it is out of the count, so the reserve returns its share at the next hour.
func TestNightlyCountKeepsAnUnadoptedUploadUntilOrphanGcDeletesIt(t *testing.T) {
	fixture := newNightlyFixture(t)
	key, _, body := fixture.putSegment("unadopted upload")
	segmentCluster := fixture.segmentCluster()
	stored := func(label string, result *NightlyResult) int64 {
		t.Helper()
		if !result.Complete {
			t.Fatalf("%s: an incomplete night %+v", label, result)
		}
		networkBytes := result.NetworkBytes[fixture.check.networkId]
		if networkBytes == nil {
			t.Fatalf("%s: the repo's network has no count", label)
		}
		return networkBytes.StoredByteCount()
	}

	if count := stored("at its upload", fixture.runPass()); count != int64(len(body)) {
		t.Fatalf("at its upload: %d bytes, want the upload's %d", count, len(body))
	}
	fixture.clock.Advance(25*time.Hour + time.Minute)
	if count := stored("at 25 h", fixture.runPass()); count != int64(len(body)) || !fixture.stands(segmentCluster, key) {
		t.Fatalf("at 25 h: %d bytes", count)
	}
	fixture.clock.Advance(24 * time.Hour)
	if count := stored("at 49 h", fixture.runPass()); count != int64(len(body)) || !fixture.stands(segmentCluster, key) {
		t.Fatalf("a minute short of its bound: %d bytes", count)
	}

	// the night GC deletes it still counts it: the count is read before the repo's GC
	fixture.clock.Advance(24 * time.Hour)
	result := fixture.runPass()
	if count := stored("at 73 h", result); count != int64(len(body)) || result.Orphans.DeletedCount != 1 || fixture.stands(segmentCluster, key) {
		t.Fatalf("the night it is deleted: %d bytes, %+v", count, result.Orphans)
	}
	fixture.clock.Advance(24 * time.Hour)
	if count := stored("the night after", fixture.runPass()); count != 0 {
		t.Fatalf("the night after its deletion: %d bytes still counted", count)
	}
}

// A deleted repo (owner decision 82, §48.11's table: a soft delete, shredded after 7 days unless restored) counts in
// full while it can be restored, as an active repo does, so its 7 days are reserved; once it is shredding, evacuation
// drops its records and they leave the count, and what the shred has yet to delete still counts until it goes.
func TestNightlyCountKeepsADeletedReposBytesUntilItsShredRemovesThem(t *testing.T) {
	fixture := newNightlyFixture(t)
	fixture.commit("a")
	_, _, segment := fixture.putSegment("deleted repo's segment")

	active := fixture.runPass().NetworkBytes[fixture.check.networkId]
	if active == nil || active.RepoCount != 1 || active.SegmentByteCount != int64(len(segment)) || active.BatchRecordByteCount <= 0 {
		t.Fatalf("active: %+v", active)
	}

	fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_DELETED)
	deleted := fixture.runPass().NetworkBytes[fixture.check.networkId]
	if deleted == nil || deleted.RepoCount != 1 || deleted.StoredByteCount() != active.StoredByteCount() {
		t.Fatalf("deleted, restorable: %+v, want the active count %d", deleted, active.StoredByteCount())
	}

	// past its 7 days the shred starts: evacuation drops the repo's records instead of moving them
	fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_SHREDDING)
	fixture.age()
	if evacuated := fixture.mustRun(); evacuated.ShreddedCount != 1 || evacuated.ParcelCount != 0 {
		t.Fatalf("evacuation of a shredding repo: %+v", evacuated)
	}
	shredding := fixture.runPass().NetworkBytes[fixture.check.networkId]
	if shredding == nil || shredding.BatchRecordByteCount != 0 || shredding.ParcelByteCount != 0 || shredding.PackByteCount != 0 {
		t.Fatalf("shredding, its records dropped: %+v", shredding)
	}
	if shredding.SegmentByteCount != int64(len(segment)) || shredding.StoredByteCount() != int64(len(segment)) {
		t.Fatalf("shredding, its segment not yet deleted: %+v", shredding)
	}
}
