//go:build !ios_extension && !sidecar_http

// The staged segments of a storage move's verification (§11.13.1's verify row; storage_migrate_verify.go).
//
// A small versionless version's segment lies in its push's record at the source until evacuation, up to 26 h (§11.7's
// staged row), and the source lists nothing of it meanwhile. The re-seed brings it to the destination as an upload (§11.13's
// re-seed row). A copy that lost such a segment after its version had come would therefore differ from the source's list in
// nothing. So the mirror notes each staged segment that it holds as it copies, and the verification asks for every one that
// the history has not replaced since, whatever the source lists: it stands in the destination's list with its own bytes,
// whose SHA-256 is its id.
//
// The destination's list is walked once, beside the source's, and counts those it has. It has them all where it counts as
// many as the mirror noted, so nothing is held in memory or sorted. Only where one is missing is the list read again, for
// StagedChunkCount of them at a time, to name it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Holds one copy to the staged segments that its mirror noted. See the file header.
type storageStagedCheck struct {
	store *EvsMirrorStore
	// how many segments are held in memory at once as a missing one is looked for
	chunkCount int
	// how many of them the destination's list had, and its last key, below which a list that goes back counts nothing twice
	seenCount uint64
	lastKey   string
}

// The staged segment that an object of the destination's list is, nil for any other object and for other bytes.
func (self *storageStagedCheck) segmentOf(object *protocol.EvsListedObject) ([]byte, error) {
	key, err := ParseEvsMirrorName(object.GetKey())
	if err != nil || key.Family != EvsMirrorSegments || !bytes.Equal(key.ObjectId, object.GetSha256()) {
		return nil, nil
	}
	stands, err := self.store.migrationStagedStands(key.ObjectId)
	if err != nil || !stands {
		return nil, err
	}
	return key.ObjectId, nil
}

// Takes the next object of the destination's list.
func (self *storageStagedCheck) see(object *protocol.EvsListedObject) error {
	if object.GetKey() <= self.lastKey {
		return nil
	}
	self.lastKey = object.GetKey()
	segmentId, err := self.segmentOf(object)
	if segmentId != nil {
		self.seenCount++
	}
	return err
}

// Visits each staged segment that a copy has to hold, in the order in which they came.
func (self *storageStagedCheck) each(ctx context.Context, visit func(segmentId [sha256.Size]byte) error) error {
	staged, err := openEvsMigrationStaged(self.store.store)
	if err != nil {
		return err
	}
	for number := uint64(1); number <= staged.count; number++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		segmentId, found, err := staged.numbered(number)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: the staged segments' index stopped at %d", ErrSidecarStoreFailed, number)
		}
		stands, err := self.store.migrationStagedStands(segmentId[:])
		if err != nil {
			return err
		}
		if stands {
			if err := visit(segmentId); err != nil {
				return err
			}
		}
	}
	return nil
}

// The key of a staged segment that the copy lacks, "" for none, once the destination's list was seen to its end.
func (self *storageStagedCheck) missing(ctx context.Context, destination *EvsClient, repoId Id) (string, error) {
	count := uint64(0)
	if err := self.each(ctx, func([sha256.Size]byte) error { count++; return nil }); err != nil || count <= self.seenCount {
		return "", err
	}
	chunk := map[[sha256.Size]byte]bool{}
	missing := ""
	look := func() error {
		if len(chunk) == 0 {
			return nil
		}
		err := storageMigrateListObjects(ctx, destination, repoId, func(object *protocol.EvsListedObject) error {
			segmentId, err := self.segmentOf(object)
			if segmentId != nil {
				delete(chunk, [sha256.Size]byte(segmentId))
			}
			if err == nil && len(chunk) == 0 {
				return errStorageMigrateStop
			}
			return err
		})
		if err != nil && !errors.Is(err, errStorageMigrateStop) {
			return err
		}
		for segmentId := range chunk {
			name, err := EvsMirrorSegmentKey(slices.Clone(segmentId[:])).Name()
			if err != nil {
				return err
			}
			if missing == "" || name < missing {
				missing = name
			}
		}
		if missing != "" {
			return errStorageMigrateStop
		}
		return nil
	}
	err := self.each(ctx, func(segmentId [sha256.Size]byte) error {
		chunk[segmentId] = true
		if len(chunk) < self.chunkCount {
			return nil
		}
		return look()
	})
	if err == nil {
		err = look()
	}
	if err != nil && !errors.Is(err, errStorageMigrateStop) {
		return "", err
	}
	return missing, nil
}
