// Device-local attach authorization between a member's own devices (QD-1417, QD-2006). It stands with a policy document
// or without, until the document's compute block turns it off (harness.own_devices).
// A positive decision grants only the Harness RPC endpoint. It creates no SSH
// rule in the signed projection and grants nothing to a general login.
// A device paired with this island's own (capability bit 5, D-ACL-29) takes the
// attach as the member's device, in both directions and under the same rule. Two
// paired devices are nothing to one another here.

package sidecar

import (
	"errors"
	"time"
)

// Why a device that was admitted in a member's name, by an Admin, has none of the member's agents, terminals or own
// devices, nor their vault and the model settings in it: the member has not consented to it (DESIGN §8.5). The person
// reads it at that device, with what to do.
var ErrDeviceUnconsented = errors.New("the person this device was admitted for has not confirmed it as theirs: they approve it under Approvals on a device they already use, or there with ur approve")

// Whether the own-device default covers this exact device-to-device
// Harness RPC. The endpoint still checks the command, both SSH keys, the
// verified flow principal and the signed origin for this exchange.
func (self *AclState) AllowsDeviceHarnessAttach(source AclSubject, destination AclSubject, user string, now time.Time) bool {
	if self == nil || user != "agent" || source.Id == destination.Id || self.ComputeRows().GetOwnDeviceAttachOff() {
		return false
	}
	features, ok := self.view.(aclAuthFeatureView)
	if !ok || !features.AuthFeatureOn(AuthFeatureEnclaves) {
		return false
	}
	from, fromPaired := self.harnessAttachMember(source, now.UnixMilli())
	to, toPaired := self.harnessAttachMember(destination, now.UnixMilli())
	return from != (Id{}) && from == to && !(fromPaired && toPaired)
}

// Derive the member from a live, untagged device admission the member consented to, as an Admin may admit a device in
// anyone's name (DESIGN §8.5). Ignore a supplied member id and retain the caller's hard denies at both ends.
// A paired device is no device of the member's here. Only the attach takes it.
func (self *AclState) harnessDeviceMember(subject AclSubject, nowMs int64) Id {
	member, paired := self.harnessAttachMember(subject, nowMs)
	if paired {
		return Id{}
	}
	return member
}

// harnessDeviceMember, or the member a paired device's standing admission
// names, with paired set. A store indexer's designation ends the latter. The
// person confirmed a pairing on both devices, so it asks for no consent.
func (self *AclState) harnessAttachMember(subject AclSubject, nowMs int64) (member Id, paired bool) {
	device := self.harnessAdmittedDevice(subject, nowMs)
	if device == nil || !device.paired && !self.sidecarConsented(device) {
		return Id{}, false
	}
	return device.memberId, device.paired
}

// Whether nothing but the member's consent keeps the device from being theirs.
func (self *AclState) harnessUnconsented(subject AclSubject, nowMs int64) bool {
	device := self.harnessAdmittedDevice(subject, nowMs)
	return device != nil && !device.paired && !self.sidecarConsented(device)
}

// The live, untagged and undenied device of a current member, or a paired one, whether the member consented to it or
// not. Nil for every other subject.
func (self *AclState) harnessAdmittedDevice(subject AclSubject, nowMs int64) *aclSidecarState {
	if subject.Kind != AclSubjectSidecar || subject.Id == (Id{}) {
		return nil
	}
	resolved := self.resolve(&subject, nowMs)
	device := resolved.sidecar
	if resolved.deny != 0 || !aclConfigSignerAdmission(device) || !configRowMemberDevice(device.facts.Row) && !device.paired ||
		nowMs < device.facts.Row.GetAdmittedTimeMs() || self.view.Member(device.memberId) == nil {
		return nil
	}
	return device
}

// A dual-role row deliberately has no ordinary ACL subject class. Resolve
// only the live sponsor of an admitted agents' incarnation, keeping caller
// denials and requiring signed sponsor consent and its entire time bound.
func (self *AclState) harnessEnclaveMember(subject AclSubject, now time.Time) Id {
	if self == nil || subject.Kind != AclSubjectSidecar || subject.Id == (Id{}) || subject.Deny != 0 {
		return Id{}
	}
	device := self.sidecarState(subject.Id)
	sponsor, ok := self.view.Sponsor(subject.Id)
	if !ok || device == nil || device.valid || device.memberGone || device.memberId != sponsor ||
		!self.agentsEnclaveAdmission(device) || !self.EvsMember(subject.Id, sponsor, now) {
		return Id{}
	}
	return sponsor
}
