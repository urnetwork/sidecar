//go:build sidecar_testhooks

package evsservice

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// A move's mirror of the world's store, not copied yet.
func (self *dropIndexClientWorld) moveMirror() *sidecar.EvsMirror {
	self.t.Helper()
	mirror, err := self.secondDevice(self.t).MigrationMirrorForTest(self.repoId, testId("a move past a drop"))
	if err != nil {
		self.t.Fatal(err)
	}
	return mirror
}

// The store's history from a move's mirror at the store it moves to, read there as at the source.
func (self *dropIndexClientWorld) checkMoved(mirror *sidecar.EvsMirror, entries [][]byte, count int, newest string) *dropIndexClientWorld {
	t := self.t
	t.Helper()
	next := self.nextSite(t)
	result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store())
	if err != nil || !result.Whole() {
		t.Fatalf("the replay: %+v, %v", result, err)
	}
	for key, object := range next.objects() {
		for i, entry := range entries {
			if bytes.Contains(object, entry) {
				t.Errorf("%s holds the entry of dropped version %d", key, i+1)
			}
		}
	}
	next.checkDroppedVersionReaders(next.mirrored(), count, newest)
	return next
}

// A store's move goes on past what a DROP took (DESIGN §11.13.1's copy row; EVS2-M10-22): the copy holds the zeros to
// the DROP, and the replay carries both to the store it moves to.
func TestMoveGoesPastDroppedVersions(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	entries := world.entriesOf(3)
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	world.checkMoved(mirror, entries, 3, "gamma")
}

// The same of a push in parts, whose changes the copy keeps on disk.
func TestMoveGoesPastDroppedVersionsOfAPushInParts(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.partsAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	world.checkMoved(mirror, nil, 2, "beta")
}

// Segments the source's drop job deleted: the copy leaves out those the dropped versions alone named and counts them.
func TestMoveGoesPastDroppedSegments(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	world.dropAndWriteOn(preview)
	deleted := world.deleteDroppedSegments(written)
	mirror := world.moveMirror()
	result, err := mirror.SyncMigrationForTest(world.ctx)
	if err != nil || deleted != 3 || result.DroppedMissingCount != deleted {
		t.Fatalf("the copy left out %+v of %d deleted segments: %v", result, deleted, err)
	}
	world.checkMoved(mirror, nil, 3, contents[2]).checkKeptSegment(written)
}

// A DROP that commits while the copy runs, past the head it listed: the source serves the versions as zeros at once, and
// the copy lists it again and finds the DROP.
func TestMoveListsAgainForADropPastItsHead(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	source := world.clientArgs.Transport
	racing := &moveRacingTransport{next: source, race: func() { world.dropAndWriteOn(preview) }}
	world.clientArgs.Transport = racing
	mirror := world.moveMirror()
	world.clientArgs.Transport = source
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	if racing.listCount != 3 {
		t.Errorf("the source's refs were listed %d times", racing.listCount)
	}
	world.checkMoved(mirror, nil, 3, "gamma")
}

// Zeros no DROP took end a move's copy, though the ref dropped other versions.
func TestMoveRefusesZerosNoDropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	pushId := world.dropAndWriteOn(preview)
	zeroing := &entryZeroingTransport{next: world.clientArgs.Transport, pushId: pushId, zero: true}
	world.clientArgs.Transport = zeroing
	if _, err := world.moveMirror().SyncMigrationForTest(world.ctx); !errors.Is(err, sidecar.ErrEvsEntryRefused) || errors.Is(err, sidecar.ErrEvsReadStale) {
		t.Errorf("a move took zeros no DROP covers: %v", err)
	}
	if zeroing.zeroedCount == 0 {
		t.Error("no entry version was zeroed on the way")
	}
}

// Runs race once, before the first read after the source's refs were listed.
type moveRacingTransport struct {
	next      http.RoundTripper
	race      func()
	listCount int
}

func (self *moveRacingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/refs") {
		self.listCount += 1
	}
	if strings.HasSuffix(request.URL.Path, "/read") && self.race != nil {
		race := self.race
		self.race = nil
		race()
	}
	return self.next.RoundTrip(request)
}

// A store whose first drop table was never written, its append lost or waiting for a clock it can trust, answers the
// versions that came to it as dropped all the same, the head's window naming the DROP.
func TestMovedDroppedVersionsReadAsDroppedWithoutTheirTable(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	next := world.nextSite(t)
	if result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store()); err != nil || !result.Whole() {
		t.Fatalf("the replay: %+v, %v", result, err)
	}
	cluster, err := next.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.Delete(next.ctx, DropsKey(next.repoId)); err != nil {
		t.Fatal(err)
	}
	next.clock.Advance(DefaultDropSettings().TableCacheTtl)
	for version := uint64(1); version <= 3; version += 1 {
		var content bytes.Buffer
		_, err := next.repo.ReadVersion(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: version}, &content)
		if !errors.Is(err, sidecar.ErrEvsDropped) || content.Len() != 0 {
			t.Errorf("version %d reads %d bytes: %v", version, content.Len(), err)
		}
	}
}

// A version that came without its content, and whose DROP the store's own table calls void, is answered 503: never as a
// version, which no reader could check, and never as dropped.
func TestMovedDroppedVersionsAreNotServedWithoutTheirDrop(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.moveMirror()
	if _, err := mirror.SyncMigrationForTest(world.ctx); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	next := world.nextSite(t)
	if result, err := next.repo.ReplayMigrationForTest(next.ctx, mirror.Store()); err != nil || !result.Whole() {
		t.Fatalf("the replay: %+v, %v", result, err)
	}
	cluster, err := next.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := next.host.Budget.AdmitP1(next.ctx, "meta-1", connect.Id(next.networkId), sidecar.WriteCost{ImmediateByteCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Close()
	if _, err := next.engine.drops.Update(grant.Context(), cluster, next.repoId, func(state *DropTableState, now time.Time) (bool, error) {
		for _, drop := range state.Drops {
			state.Voids = append(state.Voids, &DropVoidRecord{DropId: drop.DropId, State: DropStateRefusedMismatch})
		}
		state.Drops = nil
		return 0 < len(state.Voids), nil
	}); err != nil {
		t.Fatal(err)
	}
	next.clock.Advance(DefaultDropSettings().TableCacheTtl)
	for version := uint64(1); version <= 3; version += 1 {
		var content bytes.Buffer
		_, err := next.repo.ReadVersion(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Version: version}, &content)
		var refused *sidecar.EvsError
		if !errors.As(err, &refused) || refused.Status != http.StatusServiceUnavailable || content.Len() != 0 {
			t.Errorf("version %d reads %d bytes: %v", version, content.Len(), err)
		}
	}
	var kept bytes.Buffer
	if _, err := next.repo.ReadHead(next.ctx, &sidecar.EvsReadArgs{Path: "a.txt"}, &kept); err != nil || kept.Len() == 0 {
		t.Errorf("the head reads %d bytes: %v", kept.Len(), err)
	}
}
