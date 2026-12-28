//go:build !ios_extension && !sidecar_http

// What a person loses with this device: what the warning on top of an app's screens says, until something else could
// bring them back.

package sidecar

import "slices"

// OnlyDevice's answer changed.
const SidecarEventOnlyDevice SidecarEventKind = "only_device"

// What is lost with this device alone.
type SidecarOnlyDevice string

const (
	// Nothing, or it isn't known: a warning is never a guess.
	SidecarOnlyDeviceNo SidecarOnlyDevice = ""
	// The way in: no other device of the person's, no recovery code that counts and no admin could let a new device in.
	SidecarOnlyDeviceAccess SidecarOnlyDevice = "access"
	// What is stored: the network's one store is on this device (Community), whoever could let a new one in.
	SidecarOnlyDeviceStore SidecarOnlyDevice = "store"
	// What is stored in the person's enclave: once its cloud has restarted it, only an Owner's device that is in its log
	// already opens it, and this is the last one. No recovery code helps then (owner decision 1632).
	SidecarOnlyDeviceEnclave SidecarOnlyDevice = "enclave"
)

// Whether nothing but this device could let its person in again: an enclave that is locked lets in no other either.
func (self SidecarOnlyDevice) LastWayIn() bool {
	return self == SidecarOnlyDeviceAccess || self == SidecarOnlyDeviceEnclave
}

// An install, and each entry of the log, may change who lets a new device in. It is one look at the devices.
func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		sidecar.tellOnlyDevice()
	})
}

// What this person loses if they lose this device, at the newest state of the log and the plan known now. The plan's
// change is a storage event of its own.
func (self *Sidecar) OnlyDevice() SidecarOnlyDevice {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil {
		return SidecarOnlyDeviceNo
	}
	mode, holderId, _ := self.knownStorageModeAndHolder()
	own, ok := self.approvalCapableAdmission(authority)
	if mode == "" || !ok {
		return SidecarOnlyDeviceNo
	}
	if mode == StorageModeIsland {
		if holderId != nil && *holderId == identity.SidecarId {
			return SidecarOnlyDeviceStore
		}
		return SidecarOnlyDeviceNo
	}
	state, err := self.verifiedConfigState()
	if err == nil && self.lastEnclaveOpener(state, identity.SidecarId) {
		return SidecarOnlyDeviceEnclave
	}
	if err != nil || startOverAdmissionAt(state, own.MemberId, identity.SidecarId, self.statementTime()).By != SidecarAdmitterNobody {
		return SidecarOnlyDeviceNo
	}
	return SidecarOnlyDeviceAccess
}

// Whether an enclave has the network's storage, and sidecarId is the only device in its log that may open it again
// (enclaveStoreDisk.admits).
func (self *Sidecar) lastEnclaveOpener(state *ConfigState, sidecarId Id) bool {
	inUse, network := self.storageCopiesOf()
	now := self.statementTime()
	if !network || !storageJoinStateOf(state, inUse) || !state.OwnersConsentedDevice(sidecarId, now) {
		return false
	}
	if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(self.storageHolderNow(*inUse.HolderId))); !enclave {
		return false
	}
	return !slices.ContainsFunc(state.SidecarIds(), func(otherId Id) bool {
		return otherId != sidecarId && state.OwnersConsentedDevice(otherId, now)
	})
}

// Tells the host once each time OnlyDevice is another than it heard last.
func (self *Sidecar) tellOnlyDevice() {
	only := self.OnlyDevice()
	if told, _ := self.onlyDeviceTold.Swap(only).(SidecarOnlyDevice); told != only {
		self.emitEvent(SidecarEvent{Kind: SidecarEventOnlyDevice})
	}
}
