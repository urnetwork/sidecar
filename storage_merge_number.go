//go:build !sidecar_http && !ios_extension

// The person's word on the log that the hosted store keeps, where this device can't tell by itself whose it is
// (storage_merge_log.go's trust row): a device that it isn't paired with began that log, and the entry that designates
// this one was folded into a base since. The person compares the number that this device shows with the one that a device
// of that log shows for this device, as at a join (storage_join.go).
//
// Equal digits make the log trusted, on the mark in storage.state, and that log alone: another Genesis is another number.
// Without them nothing of this store is entered there, and a log that says this store was given over closes it to writes
// and does no more.

package sidecar

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The number over the hosted store's log for this device, "" where nothing is to be compared: no store at home, no log
// there, the store's own log, or one that is trusted already.
func (self *Sidecar) StorageMergeNumber(ctx context.Context) (string, error) {
	component := self.storageComponent()
	if component == nil {
		return "", nil
	}
	service, _ := component.heldNetwork()
	if service == nil {
		return "", nil
	}
	_, number, err := component.mergeNumber(ctx, service)
	return number, err
}

// The person compared StorageMergeNumber with the number that a device of the network's shows for this one, on /dev/tty or
// in an app (origin, never MCP or a hook). Anything but digits in number is ignored. ErrStorageJoinMismatch for other
// digits, which change nothing.
func (self *Sidecar) ConfirmStorageMergeNumber(ctx context.Context, number string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	component := self.storageComponent()
	if component == nil {
		return ErrStorageJoinUnknown
	}
	service, network := component.heldNetwork()
	if service == nil {
		return ErrStorageJoinUnknown
	}
	return component.confirmMergeNumber(ctx, service, network, number)
}

// The store this component holds, nil for none, and whether it is a network store.
func (self *storageComponent) heldNetwork() (StorageHeld, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.service, self.network
}

// Both logs as they are now, and the number to compare, "" for none.
func (self *storageComponent) mergeNumber(ctx context.Context, service StorageHeld) (*storageMergeLook, string, error) {
	look, err := self.lookAtBothLogs(ctx, service)
	switch {
	case errors.Is(err, errStorageMergeNoLog), errors.Is(err, ErrStorageMigrationIncomplete):
		// one of the two has no log yet
		return nil, "", nil
	case err != nil:
		return nil, "", err
	case look.trusted || look.hosted.genesisChain == look.sourceGenesisSha256:
		return look, "", nil
	}
	number, err := SafetyNumber(look.hosted.genesisChain[:], bridge.SigningKeyHash(look.ownKey))
	return look, number, err
}

// Trusts the hosted service's log where the person entered its number, while no change-over runs.
func (self *storageComponent) confirmMergeNumber(ctx context.Context, service StorageHeld, network bool, number string) error {
	if !self.merge.judgeLock.TryLock() {
		// the change-over runs, and it began with a trusted log
		return ErrStorageMoveOpen
	}
	defer self.merge.judgeLock.Unlock()
	look, want, err := self.mergeNumber(ctx, service)
	if err != nil {
		return err
	}
	if want == "" {
		return nil
	}
	if subtle.ConstantTimeCompare(safetyNumberDigits(number), []byte(want)) != 1 {
		return ErrStorageJoinMismatch
	}
	var mark *storageMergeMark
	if look.mark != nil && bytes.Equal(look.mark.HostedGenesisSha256, look.hosted.genesisChain[:]) {
		mark = look.mark.clone()
	} else {
		mark = &storageMergeMark{
			SourceGenesisSha256: look.sourceGenesisSha256[:], HostedGenesisSha256: bytes.Clone(look.hosted.genesisChain[:]), Network: network,
		}
		mark.see(look.hosted)
	}
	mark.Trusted = true
	networkId := service.NetworkId()
	if err := self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) { record.StoreMerge = mark }); err != nil {
		return err
	}
	if _, err := self.judgeMergeWithLock(ctx, service, network); err != nil {
		// the word stands, and the next judgement acts on it
		self.sidecar.log.Infof("[storage]the hosted log was not asked again after its number was compared: %s", err)
	}
	return nil
}
