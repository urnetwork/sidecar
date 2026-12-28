//go:build !sidecar_http && !ios_extension

// Until when a store's objects came in raw (§11.13's orphans row): as copies of another store's, in the order of their keys,
// by an export brought back (storage_import.go) or as a full copy that then took the holder's place (storage_copy_store.go).
//
//	why    a store dates an object as it lands. A push writes its segments before the pidx/ entry that names them, and the
//	       nightly jobs tell by those dates what no push took up. An object that came in raw has the day of the copying, and
//	       all of pidx/ lands before the first of seg/. What names it may also have been left out, since the other store's
//	       disk didn't give it (storage_unreadable.go)
//	rule   so no job that deletes judges such an object by its date, nor by what nothing here says of it (BlobsRawUntil)
//	when   MarkRaw stands before the first of them lands, with no end while they come in, and while the network's devices bring
//	       what the copy or the export lacked: a segment that one of them sends again may have landed at a first try days ago.
//	       Its end is written just before the store's re-seed gate goes off (StorageService.setTakeOver, StorageRecovery), or
//	       with the last object of an export that no device adds to. What a kill leaves in the middle has no end, and nothing
//	       is judged there
//	moves  a move between two stores goes push by push, and each lands as a push does: it needs no mark, and takes none along
//
// The mark is a control file (migrate/raw-until), which no export lists. Every store that is copied raw gets its own.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
)

const (
	storageRawName = storageMigratePrefix + "raw-until"
	// objects still come in raw
	storageRawGoing = math.MaxInt64
)

var _ BlobRawStore = (*storageBlobStore)(nil)

// Marks what comes into the store as raw from here on (going), or everything that stands in it now, and what lands after that
// as this store's own. Durable once it returns nil. The end is no earlier than the date of any object, so a clock that was
// put back since dates none past it: a process's first reads every object's header.
func (self *StorageBackend) MarkRaw(ctx context.Context, going bool) error {
	untilMs := int64(storageRawGoing)
	if going {
		if until, err := self.RawUntil(ctx); err == nil && until.UnixMilli() == untilMs {
			return nil
		}
	} else {
		if err := self.learnStamps(ctx); err != nil {
			return err
		}
		self.holdLock.Lock()
		untilMs = max(self.clock.Now().UnixMilli(), self.holdStampMs)
		self.holdLock.Unlock()
	}
	return self.WriteControl(ctx, storageRawName, binary.BigEndian.AppendUint64(nil, uint64(untilMs)))
}

// The date up to which the store's objects came in raw, zero for a store that none did: BlobRawStore's.
func (self *StorageBackend) RawUntil(ctx context.Context) (time.Time, error) {
	content, err := self.ReadControl(ctx, storageRawName)
	if errors.Is(err, ErrBlobNotFound) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if len(content) != 8 {
		return time.Time{}, fmt.Errorf("%w: a mark of %d bytes", ErrStorageDamaged, len(content))
	}
	return time.UnixMilli(int64(binary.BigEndian.Uint64(content))).UTC(), nil
}

// The store's.
func (self *storageBlobStore) RawUntil(ctx context.Context) (time.Time, error) {
	return self.backend.RawUntil(ctx)
}
