//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What comes into a store raw, by an export brought back or as a full copy that took the holder's place, over the nights that
// follow (storage_backend_raw.go): all of pidx/ lands hours before the segments that it names.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Two repositories, each with a pack whose record brought three segments, the segments, and what pidx/ says of the pack.
type storageRawTestRepos struct {
	repoIds  []sidecar.Id
	contents map[string]string
	// the second one's pack and its entry
	packKey  string
	entryKey string
}

func newStorageRawTestRepos(t *testing.T, networkId sidecar.Id) *storageRawTestRepos {
	t.Helper()
	repos := &storageRawTestRepos{contents: map[string]string{}}
	for i := range 2 {
		sum := sha256.Sum256(fmt.Appendf(nil, "a repo that comes in raw %d", i))
		repos.repoIds = append(repos.repoIds, sidecar.Id(sum[:16]))
	}
	slices.SortFunc(repos.repoIds, func(a sidecar.Id, b sidecar.Id) int { return bytes.Compare(a[:], b[:]) })
	for i, repoId := range repos.repoIds {
		repoObject, err := sidecar.MarshalEvsRepoObject(&protocol.EvsRepoObject{
			RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: protocol.EvsRepoState_EVS_REPO_ACTIVE,
			Format: sidecar.EvsRepoFormat2, NetworkId: networkId.Bytes(),
		})
		if err != nil {
			t.Fatal(err)
		}
		repos.contents[sidecar.EvsRepoObjectKey(repoId)] = string(repoObject)
		record := storageRawTestRecord(t, 29_000_000, uint32(i), repoId, 1, fmt.Sprintf("a push to the repo %d", i))
		for j := range 3 {
			body := fmt.Sprintf("the segment %d of the repo %d", j, i)
			segmentId := sha256.Sum256([]byte(body))
			record.SegmentIds = append(record.SegmentIds, segmentId)
			repos.contents[evsservice.SegmentKey(repoId, segmentId)] = body
		}
		pack, err := evsservice.BuildContainer(protocol.EvsContainerKind_EVS_CONTAINER_PACK, []*evsservice.ContainerRecord{record}, nil)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := proto.Marshal(pack.RefEntries[record.RefId])
		if err != nil {
			t.Fatal(err)
		}
		repos.packKey = evsservice.PackKey(repoId, pack.Id)
		repos.entryKey = evsservice.PidxKey(repoId, record.RefId, 1, pack.Id)
		repos.contents[repos.packKey], repos.contents[repos.entryKey] = string(pack.Bytes), string(entry)
	}
	return repos
}

// The push of body to repoId's own ref as its batch held it, header included; the batch itself is nowhere in the store.
func storageRawTestRecord(t *testing.T, minute uint32, seq uint32, repoId sidecar.Id, version uint64, body string) *evsservice.ContainerRecord {
	t.Helper()
	timeMs, pushId := int64(minute)*60_000, sha256.Sum256([]byte(body))
	writer := sidecar.NewEvsBatchWriter(7, minute, seq, timeMs)
	place, err := writer.Add(&sidecar.EvsBatchRecord{
		Type: protocol.EvsBatchRecordType_EVS_BATCH_PUSH, RepoId: repoId, RefId: repoId, PushId: sidecar.Id(pushId[:16]), TimeMs: timeMs, Body: []byte(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := writer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &evsservice.ContainerRecord{RefId: repoId, Version: version, Place: place, Bytes: batch[place.GetOffset() : place.GetOffset()+place.GetLength()]}
}

// Three nights over blobs, whose raw objects are in. want stands after them. Of two segments that landed since, the one that an
// entry of its own names stands too, and the one that nothing names is gone.
func (self *storageRawTestRepos) nights(t *testing.T, clock *sidecartest.FakeClock, blobs sidecar.BlobStore, want map[string]string) {
	t.Helper()
	// a night that deletes more than one object waits for a clock that nobody moves
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	repoId := self.repoIds[1]
	put := func(key string, body []byte) {
		t.Helper()
		if _, err := cluster.PutIfNoneMatch(ctx, key, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	clock.Advance(time.Minute)
	named, orphan := sha256.Sum256([]byte("pushed since")), sha256.Sum256([]byte("uploaded since, and never pushed"))
	namedKey, orphanKey := evsservice.SegmentKey(repoId, named), evsservice.SegmentKey(repoId, orphan)
	put(namedKey, []byte("pushed since"))
	put(orphanKey, []byte("uploaded since, and never pushed"))
	record := storageRawTestRecord(t, 29_000_001, 0, repoId, 2, "a later push")
	record.SegmentIds = [][32]byte{named}
	pack, err := evsservice.BuildContainer(protocol.EvsContainerKind_EVS_CONTAINER_PACK, []*evsservice.ContainerRecord{record}, nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := proto.Marshal(pack.RefEntries[repoId])
	if err != nil {
		t.Fatal(err)
	}
	put(evsservice.PackKey(repoId, pack.Id), pack.Bytes)
	put(evsservice.PidxKey(repoId, repoId, 2, pack.Id), entry)

	deleted := 0
	for night := range 3 {
		clock.Advance(25 * time.Hour)
		result := storageRawTestNight(t, ctx, clock, blobs)
		if !result.HasHorizon || result.OrphanSkippedRepoCount != 0 || result.UnnamedDeletedCount != 0 {
			t.Fatalf("night %d judged not everything, or too much: %+v", night, result)
		}
		deleted += result.Orphans.DeletedCount
	}
	for _, key := range slices.Sorted(maps.Keys(want)) {
		if _, err := cluster.Head(ctx, key); err != nil {
			t.Errorf("%s after three nights: %v", key, err)
		}
	}
	if _, err := cluster.Head(ctx, namedKey); err != nil {
		t.Errorf("a segment pushed since: %v", err)
	}
	if _, err := cluster.Head(ctx, orphanKey); !errors.Is(err, sidecar.ErrBlobNotFound) || deleted != 1 {
		t.Errorf("a segment that landed since and that nothing names: %v, %d deleted", err, deleted)
	}
}

// One night, as a device's own store runs it.
func storageRawTestNight(t *testing.T, ctx context.Context, clock *sidecartest.FakeClock, blobs sidecar.BlobStore) *evsservice.NightlyResult {
	t.Helper()
	budget, err := evsservice.NewLocalWriteOrder(clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	host := &sidecar.ServiceHost{
		Blobs: blobs, Budget: budget, Clock: clock, ClockCheck: sidecartest.NewFakeClockCheck(nil), Gates: sidecar.NewStorageGates(sidecar.NewId(), nil),
	}
	pass, err := evsservice.NewNightlyPass(host, &evsservice.NightlyPassDeps{
		NoStoredCounts: true, SegmentClusterBusy: func(context.Context, string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	result, err := pass.Run(ctx, cluster.ClusterId(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// Changes the last byte of the one file in directory that ends with body.
func storageRawTestDamage(t *testing.T, directory string, body string) {
	t.Helper()
	damaged := 0
	if err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() || runtime.GOOS == "windows" && entry.Name() == "lock" {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil || !bytes.HasSuffix(content, []byte(body)) {
			return err
		}
		damaged += 1
		content[len(content)-1] ^= 0xff
		return os.WriteFile(path, content, 0o600)
	}); err != nil || damaged != 1 {
		t.Fatalf("%d files damaged: %v", damaged, err)
	}
}

// An export of two repositories that takes hours to come back: the nights after it delete nothing that came with it, also where
// the disk that it was made on didn't give the second one's pack, whose entry named all of its segments. A restore that was cut
// off leaves a store where a night judges nothing, and the next run brings the rest.
func TestNightsAfterARestoreKeepWhatCameWithIt(t *testing.T) {
	for _, leftOut := range []bool{false, true} {
		store := newStorageExportTestStore(t)
		repos := newStorageRawTestRepos(t, store.networkId)
		for _, key := range slices.Sorted(maps.Keys(repos.contents)) {
			storageExportTestPut(t, store.backend, key, []byte(repos.contents[key]))
		}
		// its own repo has no ref, as the two have none
		storageExportTestDelete(t, store.backend, store.headKey())
		want := storageExportTestLive(t, store.backend)
		if leftOut {
			storageRawTestDamage(t, store.directory, repos.contents[repos.packKey])
			delete(want, repos.packKey)
			delete(want, repos.entryKey)
		}
		root := t.TempDir()
		if _, err := store.export(t, root, 0); err != nil {
			t.Fatal(err)
		}
		genesis, signedGenesis := &bridge.Genesis{}, &bridge.Signed{}
		if err := proto.Unmarshal(store.world.SignedGenesis(), signedGenesis); err != nil || proto.Unmarshal(signedGenesis.GetBody(), genesis) != nil {
			t.Fatal("the fixture's Genesis does not parse")
		}
		anchor := sha256.Sum256(store.world.SignedGenesis())
		offer, err := storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId, Genesis: genesis, AnchorGenesisSha256: anchor[:]})
		if err != nil {
			t.Fatal(err)
		}
		destination := newStorageExportTestBackend(t, store.clock, nil)
		if until, err := destination.RawUntil(t.Context()); err != nil || !until.IsZero() {
			t.Fatalf("an empty store is raw until %s, %v", until, err)
		}

		// the first run ends in the middle of the second one's segments
		cut, cancel := context.WithCancel(t.Context())
		defer cancel()
		count := 0
		offer.Progress = func(sidecar.StorageImportProgress) {
			store.clock.Advance(2 * time.Hour)
			if count += 1; count == len(want)-1 {
				cancel()
			}
		}
		if _, err := offer.RestoreInto(cut, destination); err == nil {
			t.Fatal("the first run was not cut off")
		}
		middle := storageExportTestLive(t, destination)
		for range 3 {
			store.clock.Advance(25 * time.Hour)
			if result := storageRawTestNight(t, t.Context(), store.clock, destination.BlobStore()); result.Orphans.CandidateCount != 0 || result.Orphans.DeletedCount != 0 {
				t.Fatalf("a night in the middle of a restore: %+v", result.Orphans)
			}
		}
		if got := storageExportTestLive(t, destination); len(middle) == 0 || len(want) <= len(middle) || !mapsEqual(got, middle) {
			t.Fatalf("%d objects of %d stand after the nights in the middle, %d before", len(got), len(want), len(middle))
		}

		if _, err := offer.RestoreInto(t.Context(), destination); err != nil {
			t.Fatal(err)
		}
		if got := storageExportTestLive(t, destination); !mapsEqual(got, want) {
			t.Fatalf("the restored store holds %d objects of %d", len(got), len(want))
		}
		if until, err := destination.RawUntil(t.Context()); err != nil || !until.Equal(store.clock.Now().Truncate(time.Millisecond)) {
			t.Fatalf("the restored store is raw until %s, %v", until, err)
		}
		repos.nights(t, store.clock, destination.BlobStore(), want)
	}
}

// The same of a full copy whose first pass took hours and that then took the holder's place.
func TestNightsAfterACopyTookOverKeepWhatItBrought(t *testing.T) {
	for _, leftOut := range []bool{false, true} {
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		repos := newStorageRawTestRepos(t, sidecar.NewId())
		want, unread := maps.Clone(repos.contents), []string{}
		if leftOut {
			unread = append(unread, repos.packKey)
			delete(want, repos.packKey)
			delete(want, repos.entryKey)
		}
		blobs := sidecar.StorageCopyInPlaceForTest(t, clock, repos.contents, unread, func() { clock.Advance(2 * time.Hour) })
		repos.nights(t, clock, blobs, want)
	}
}

// A try of a device to bring its part landed a segment and went no further. The store is raw with no end while the devices bring
// theirs, so each of five nights leaves it. On the fifth day the device sends it again: the store has it, dated the first day,
// and the version that names it goes in. It also sends a segment that the lost store's disk didn't give, which lands days after
// the entry that names it. Then every device is done and the mark has its end, past both: five more nights leave them, and one
// that landed since and that nothing names goes.
func TestASegmentSentAgainOnTheFifthDayStands(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := newStorageExportTestBackend(t, clock, nil)
	repos := newStorageRawTestRepos(t, sidecar.NewId())
	if err := backend.MarkRaw(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	// the one repo's pack and what names it come with the fifth day's push, as the other's missing segment does
	fifthDay := []string{evsservice.SegmentKey(repos.repoIds[0], sha256.Sum256([]byte("the segment 1 of the repo 0"))), repos.packKey, repos.entryKey}
	for _, key := range slices.Sorted(maps.Keys(repos.contents)) {
		if !slices.Contains(fifthDay, key) {
			storageExportTestPut(t, backend, key, []byte(repos.contents[key]))
		}
	}
	nights := func(when string) (deleted int) {
		t.Helper()
		for night := range 5 {
			clock.Advance(25 * time.Hour)
			result := storageRawTestNight(t, t.Context(), clock, backend.BlobStore())
			if result.UnnamedDeletedCount != 0 {
				t.Fatalf("%s, night %d: %+v", when, night, result)
			}
			deleted += result.Orphans.DeletedCount
		}
		return deleted
	}
	if deleted := nights("while the devices bring their part"); deleted != 0 {
		t.Fatalf("%d segments of a try that broke were deleted", deleted)
	}
	for _, key := range fifthDay {
		body, ok := repos.contents[key]
		if !ok {
			t.Fatalf("the fixture has no %s", key)
		}
		storageExportTestPut(t, backend, key, []byte(body))
	}
	if err := backend.MarkRaw(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	body := []byte("uploaded since, and never pushed")
	storageExportTestPut(t, backend, evsservice.SegmentKey(repos.repoIds[1], sha256.Sum256(body)), body)
	if deleted := nights("once every device is done"); deleted != 1 {
		t.Fatalf("%d segments were deleted of the one that nothing names", deleted)
	}
	if got := storageExportTestLive(t, backend); !mapsEqual(got, repos.contents) {
		t.Fatalf("%d objects of %d stand", len(got), len(repos.contents))
	}
}

// The mark's end is no earlier than what stands, though the clock was put back since, and an object whose header doesn't read
// doesn't keep it from its end.
func TestTheRawMarkEndsPastWhatStands(t *testing.T) {
	directory := t.TempDir()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart().Add(48 * time.Hour))
	backend := newStorageExportTestBackendAt(t, directory, clock, nil)
	if err := backend.MarkRaw(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	storageExportTestPut(t, backend, "seg/a/1", []byte("an object from a day ahead"))
	storageExportTestPut(t, backend, "seg/a/0", bytes.Repeat([]byte("damaged"), 100))
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	storageExportTestDamage(t, directory, bytes.Repeat([]byte("damaged"), 100), true)

	backend = newStorageExportTestBackendAt(t, directory, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), nil)
	if err := backend.MarkRaw(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	until, err := sidecar.BlobsRawUntil(t.Context(), backend.BlobStore())
	if err != nil || !until.Equal(clock.Now().Truncate(time.Millisecond)) {
		t.Fatalf("the store is raw until %s, %v", until, err)
	}
}
