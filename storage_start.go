//go:build !ios_extension

// Which storage a device goes on in after a start over (owner decision 1245), for the page that says so.

package sidecar

import "slices"

// The word for where a device's storage went after a start over.
type SidecarStorageStart string

const (
	// Nobody could let it into the old one, so it started its own beside it (storage_place.go).
	SidecarStorageStartOwn SidecarStorageStart = "own"
	// Another device holds the network's storage, and this one has joined it: its join was verified, or the mode wouldn't
	// say so (storage_limits.go).
	SidecarStorageStartJoined SidecarStorageStart = "joined"
)

// What became of this device's storage after a start over whose old device is still kept here. "" for a device that never
// started over, while it isn't known, and where the device goes on in the storage the old one used. A device that waits to
// be let into another's storage has its own until then, and says so.
func (self *Sidecar) StorageStart() SidecarStorageStart {
	identity, networkId := self.currentIdentity(), self.enrolledNetworkId()
	if self.instance == nil || identity == nil || networkId == nil {
		return ""
	}
	document := self.instance.currentDocument()
	record, recorded := self.networkRecordOf(*networkId)
	if document == nil || !recorded {
		return ""
	}
	oldIds := document.retainedDeviceIds(*networkId)
	if len(oldIds) == 0 {
		return ""
	}
	switch mode, holderId, _ := self.knownStorageModeAndHolder(); mode {
	case StorageModeNetwork:
		// the holder may be the old device itself, whose keys are lost
		if holderId != nil && *holderId != identity.SidecarId && !slices.Contains(oldIds, *holderId) {
			return SidecarStorageStartJoined
		}
	case StorageModeIsland:
		if record.StorePlaceId == identity.SidecarId {
			return SidecarStorageStartOwn
		}
	}
	return ""
}
