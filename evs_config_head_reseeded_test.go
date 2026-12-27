//go:build !js

// A config repo re-seeded into another store, read by a device that holds nothing of it yet.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A store that took the network's config repo in a whole move serves its pushes' records under the reseed type
// (QD-725, §11.13.1). A device that starts with none of that repo's heads, as every daemon does at a restart, reads the
// head there as it did in the store it was pushed to; a record of a type no whole push has stays refused.
func TestEvsConfigHeadReadsAReseededConfigRepo(t *testing.T) {
	ctx := context.Background()
	world := newEvsTestWorld(t)
	files := map[string][]byte{
		ConfigHeadPolicyPath: evsConfigHeadTestContent(t, ConfigHeadPolicyPath, 2*1024),
		ConfigHeadNamesPath:  evsConfigHeadTestContent(t, ConfigHeadNamesPath, 3*1024),
	}
	paths := slices.Sorted(maps.Keys(files))
	version, chain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, files)

	for _, test := range []struct {
		recordType protocol.EvsBatchRecordType
		reads      bool
	}{
		{recordType: protocol.EvsBatchRecordType_EVS_BATCH_PUSH, reads: true},
		{recordType: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, reads: true},
		{recordType: protocol.EvsBatchRecordType_EVS_BATCH_PART},
		{recordType: protocol.EvsBatchRecordType_EVS_BATCH_SEAL},
	} {
		func() {
			defer nameTestCase(t, test.recordType.String())()
			world.pushRecordType = test.recordType
			_, reader := evsConfigHeadTestReader(t, world, newEvsReadWorkingSetReplies(t, world), newEvsTestStore(t))
			head, err := reader.ReadConfigHead(ctx, version, chain[:])
			if !test.reads {
				if !errors.Is(err, ErrConfigHeadUnavailable) || !errors.Is(err, ErrEvsEntryRefused) {
					t.Fatalf("the head read from such a record: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			digests, err := evsConfigHeadTestDigests(head, paths)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range paths {
				if want, have := sha256.Sum256(files[path]), digests[path]; !bytes.Equal(want[:], have[:]) {
					t.Errorf("%s read back as other bytes", path)
				}
			}
		}()
	}
}

// A config head whose file does not come because another read settled an import, which lowered the config repo's pin
// after this read took its log: the head is read again and stands, with no alarm. It raised the missing segment's, and
// was withheld.
func TestEvsConfigHeadReadsAgainAfterAnImport(t *testing.T) {
	world := newEvsTestWorld(t)
	files := map[string][]byte{ConfigHeadPolicyPath: evsConfigHeadTestContent(t, ConfigHeadPolicyPath, 2*1024)}
	version, chain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, files)
	export := world.snapshot()
	world.push(&evsTestChange{path: "a.txt", content: []byte("after the export")})
	// evs answers a read with none of the segments it does not name
	device := evsTestReaderThrough(t, world, &evsNamedObjectsOnly{t: t, handler: world}, newEvsTestStore(t), world.gkm, evsTestId("device"))
	client := device.client
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	reader, err := NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: client.Repo(world.repoId)})
	if err != nil {
		t.Fatal(err)
	}
	var stateLock sync.Mutex
	var segmentId string
	var segment []byte
	asked := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if asked == 0 && len(read.GetRanges()) == 0 {
			return
		}
		asked += 1
		if 2 < asked {
			return
		}
		if asked == 2 {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.segments[segmentId] = segment
			return
		}
		world.restore(export)
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			segmentId = string(read.GetRanges()[0].GetSegmentId())
			segment = world.segments[segmentId]
			delete(world.segments, segmentId)
		}()
		// as another call of the client settles the import (settleImport)
		pin := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}
		if err := client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), device.clock.Now(), 1); err != nil {
			t.Error(err)
		}
		client.forgetRefHead(world.repoId, world.refId, version)
	}
	head, err := reader.ReadConfigHead(t.Context(), version, chain[:])
	if err != nil {
		t.Fatalf("the config head: %v, after %d reads for its file", err, asked)
	}
	digests, err := evsConfigHeadTestDigests(head, []string{ConfigHeadPolicyPath})
	if err != nil || digests[ConfigHeadPolicyPath] != sha256.Sum256(files[ConfigHeadPolicyPath]) || asked < 2 {
		t.Errorf("its file: %v, after %d reads for it", err, asked)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}
