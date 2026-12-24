//go:build !ios_extension && !sidecar_http

// A device that changes over from the store it used to its network's (storage_join_transition.go) reaches neither until
// that ends, so each read and save fails meanwhile, at whatever its caller reached first. Where such a failure leaves
// the core, as the daemon's answer or to an app, StorageFailure says what it comes of, so that a page words it as the
// storage moving and not as a lost connection.
//
// On every leg that has a vault. On one that joins no store there is never a change to name.

package sidecar

import (
	"fmt"
)

// The change of stores this Sidecar is in, nil for none: storage_join_transition.go's, on the legs that join one.
var storageJoinSwitching func(*Sidecar) *StorageSwitchingError

// What a read or a save fails with where this device reaches no store, beside the reasons of a vault. Each may be said
// of a store that was reached too, with more beside it: whether an act was done (actOutcomeUnknown), or its refusal.
var storageOutOfReach = []error{
	ErrStorageStoreUnreachable, ErrEvsHolderOffline, ErrGkmUnavailable, errHeadCheckStoreSeal, ErrEvsNoConfig, ErrSidecarActNoAuthority,
	ErrRecordStreamsUnavailable, errRecordUnrouted, ErrThreadVaultUnavailable, ErrProgramVaultUnavailable, ErrHarnessConfigNoVault,
}

// err, saying too that this device is changing over to another store, where it is and err comes of reaching none: a
// *StorageSwitchingError, which RecordVaultWaitingReason names. A reason a vault gives is the change's as well then,
// since the states it goes by are being replaced. Every other err is answered as it is, and so is one that says too that
// what it failed may have been done or was refused. Called with no lock held; it waits for no network.
func (self *Sidecar) StorageFailure(err error) error {
	if err == nil || storageJoinSwitching == nil || actOutcomeUnknown(err) || actRefused(err) {
		return err
	}
	if RecordVaultWaitingReason(err) == "" && !errorsIsAny(err, storageOutOfReach) {
		return err
	}
	switching := storageJoinSwitching(self)
	if switching == nil {
		return err
	}
	return fmt.Errorf("%w: %w", switching, err)
}
