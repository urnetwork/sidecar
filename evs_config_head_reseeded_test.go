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
