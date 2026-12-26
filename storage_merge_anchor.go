//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
)

// The anchor of the hosted store's log for a device that gave its own store over to it (storage_merge_home.go): the log
// that this device came to trust before it did, no older than where it last saw it. Its enrollment's anchor stays what it
// was, and names the log of the store that was given over. Nil where the mark says nothing of the store ref names.
func (self *storageMergeMark) anchor(ref StorageStoreRef) *SidecarAnchor {
	switch self.home() {
	case storageMergeHomeWaits, storageMergeHomeGiven, storageMergeHomeSetAside:
	default:
		return nil
	}
	if !self.Trusted || !storageRefHosted(ref) || !bytes.Equal(ref.GenesisSha256, self.HostedGenesisSha256) {
		return nil
	}
	return &SidecarAnchor{GenesisSha256: bytes.Clone(self.HostedGenesisSha256), Head: self.seen(), Source: SidecarAnchorStoreMerge}
}

// The anchor of the store in use where this device gave its own over to it, nil for every other.
func (self *Sidecar) mergedStorageAnchor(ref StorageStoreRef) (*SidecarAnchor, error) {
	if !storageRefHosted(ref) || len(ref.GenesisSha256) != sha256.Size {
		return nil, nil
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return nil, fmt.Errorf("the merge that the store in use came from: %w", err)
	}
	return record.StoreMerge.anchor(ref), nil
}
