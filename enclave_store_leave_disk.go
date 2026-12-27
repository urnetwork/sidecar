//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// An enclave that starts again while the storage leaves it (enclave_store_leave.go). It has forgotten all but its disk,
// whose own log says that it went on at another device. That one's log let this start in, and nothing on the disk is the
// network's storage any more: it opens to give the rest, and needs no Owner's yes.

package sidecar

import (
	"errors"
	"path/filepath"
)

// Records that the store on this disk is one that was left, where its own log says so. False where the disk couldn't be
// read, which is tried again.
func (self *enclaveCloudVolume) keepsGiving() bool {
	running, networkId := self.host.running, self.host.identity.NetworkId
	if running.givesHeldStore() || running.logNamesStore(self.host.identity.SidecarId) {
		return true
	}
	disk, err := lookAtEnclaveDisk(&enclaveKeptFs{volume: self}, filepath.Base(self.directory), networkId, running.clock, nil)
	if errors.Is(err, errEnclaveDiskEmpty) {
		return true
	}
	if err != nil {
		running.log.Infof("[storage]the enclave's disk was not read: %s", err)
		return false
	}
	moved, err := disk.sequencer.HandedOff(self.host.ctx, networkId)
	if err = errors.Join(err, disk.close()); err != nil {
		running.log.Infof("[storage]the log on the enclave's disk was not read: %s", err)
		return false
	}
	if moved == nil {
		// an earlier log that nobody finished, which opens to nobody
		return true
	}
	if err := running.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = true }); err != nil {
		running.log.Warningf("[storage]that the enclave gives the rest of the storage was not recorded: %s", err)
		return false
	}
	return true
}
