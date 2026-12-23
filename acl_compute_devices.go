// Device-local attach authorization between a member's own devices (QD-1417, QD-2006). It stands with a policy document
// or without, until the document's compute block turns it off (harness.own_devices).
// A positive decision grants only the Harness RPC endpoint. It creates no SSH
// rule in the signed projection and grants nothing to a general login.
// A device paired with this island's own (capability bit 5, D-ACL-29) takes the
// attach as the member's device, in both directions and under the same rule. Two
// paired devices are nothing to one another here.

package sidecar

import "time"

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

// Derive the member from a live, untagged device admission. Ignore a
// supplied member id and retain the caller's hard denies at both ends.
// A paired device is no device of the member's here. Only the attach takes it.
func (self *AclState) harnessDeviceMember(subject AclSubject, nowMs int64) Id {
	member, paired := self.harnessAttachMember(subject, nowMs)
	if paired {
		return Id{}
	}
	return member
}

// harnessDeviceMember, or the member a paired device's standing admission
// names, with paired set. A store indexer's designation ends the latter.
func (self *AclState) harnessAttachMember(subject AclSubject, nowMs int64) (member Id, paired bool) {
	if subject.Kind != AclSubjectSidecar || subject.Id == (Id{}) {
		return Id{}, false
	}
	resolved := self.resolve(&subject, nowMs)
	device := resolved.sidecar
	if resolved.deny != 0 || !aclConfigSignerAdmission(device) || !configRowMemberDevice(device.facts.Row) && !device.paired ||
		nowMs < device.facts.Row.GetAdmittedTimeMs() || self.view.Member(device.memberId) == nil {
		return Id{}, false
	}
	return device.memberId, device.paired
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
