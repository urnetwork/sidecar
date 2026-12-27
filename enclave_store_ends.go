//go:build !ios_extension && !sidecar_http

// The last day of a storage in an enclave that nothing brings to a newer image, before a person's yes to moving it there
// (owner decision 1633): it has to be moved out by then, or it is lost for good. The day itself is EnclaveStoreEndOf's, as
// is the line on each of the person's devices afterwards.
//
//	offered  only where the day is known and still ahead, or where the enclave renews itself, which has no such day
//	the yes  names the day that the person was shown and confirmed by itself. Another day, or none, starts no move
package sidecar

import (
	"context"
	"errors"
)

// The yes to a move into an enclave didn't name its last day, or that is another day by now.
var ErrStorageEnclaveEnds = errors.New("the day by which the storage has to leave this enclave was not confirmed, or it is another one by now: look at the move again")

const StorageRefusalEnclaveEnds = "STORAGE_ENCLAVE_ENDS"

// The last day of the network's storage in the enclave whose start sidecarId is, ms since the epoch, 0 where that enclave
// renews itself. False for one that takes no storage from this device: it isn't known here, or its day isn't, or has passed.
func (self *Sidecar) enclavePlaceEnds(ctx context.Context, sidecarId Id) (int64, bool) {
	if EnclaveStoreEndOf == nil {
		return 0, false
	}
	end, err := EnclaveStoreEndOf(ctx, self, sidecarId)
	switch {
	case err != nil || end == nil:
		return 0, false
	case end.Renews:
		return 0, true
	}
	return end.AtMs, self.clock.Now().UnixMilli() < end.AtMs
}
