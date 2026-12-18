// Device-local attach authorization for the implicit document (QD-1417, QD-2006).
// A positive decision grants only the Harness RPC endpoint. It creates no SSH
// rule in the signed projection and grants nothing to a general login.

package sidecar

import "time"

// Whether the implicit owners rule covers this exact device-to-device
// Harness RPC. The endpoint still checks the command, both SSH keys, the
// verified flow principal and the signed origin for this exchange.
func (self *AclState) AllowsDeviceHarnessAttach(source AclSubject, destination AclSubject, user string, now time.Time) bool {
	if self == nil || user != "agent" || source.Id == destination.Id || self.HasDocument() {
		return false
	}
	features, ok := self.view.(aclAuthFeatureView)
	if !ok || !features.AuthFeatureOn(AuthFeatureEnclaves) {
		return false
	}
	member := self.harnessDeviceMember(source, now.UnixMilli())
	return member != (Id{}) && member == self.harnessDeviceMember(destination, now.UnixMilli())
}

// Derive the member from a live, untagged device admission. Ignore a
// supplied member id and retain the caller's hard denies at both ends.
func (self *AclState) harnessDeviceMember(subject AclSubject, nowMs int64) Id {
	if subject.Kind != AclSubjectSidecar || subject.Id == (Id{}) {
		return Id{}
	}
	resolved := self.resolve(&subject, nowMs)
	device := resolved.sidecar
	if resolved.deny != 0 || !aclConfigSignerAdmission(device) || !configRowMemberDevice(device.facts.Row) ||
		nowMs < device.facts.Row.GetAdmittedTimeMs() || self.view.Member(device.memberId) == nil {
		return Id{}
	}
	return device.memberId
}
