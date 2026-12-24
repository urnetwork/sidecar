// Device-local attach authorization for the implicit document (QD-1417, QD-2006).
// A positive decision grants only the Harness RPC endpoint. It creates no SSH
// rule in the signed projection and grants nothing to a general login.

package sidecar

import "time"

// What keeps the member's devices from each other's Harness on this network, whichever devices they are.
const (
	// The network does not have the enclaves feature on.
	RemoteHarnessDeniedByFeature = "enclaves_off"
	// The network has an access policy, which replaces the implicit owners rule.
	RemoteHarnessDeniedByPolicy = "access_policy"
)

// Whether the implicit owners rule covers this exact device-to-device
// Harness RPC. The endpoint still checks the command, both SSH keys, the
// verified flow principal and the signed origin for this exchange.
func (self *AclState) AllowsDeviceHarnessAttach(source AclSubject, destination AclSubject, user string, now time.Time) bool {
	if self == nil || user != "agent" || source.Id == destination.Id || self.deviceHarnessDeniedBy() != "" {
		return false
	}
	member := self.harnessDeviceMember(source, now.UnixMilli())
	return member != (Id{}) && member == self.harnessDeviceMember(destination, now.UnixMilli())
}

// Which of the network's settings turns the implicit owners rule off: a RemoteHarnessDeniedBy id, or "" for none.
func (self *AclState) deviceHarnessDeniedBy() string {
	features, ok := self.view.(aclAuthFeatureView)
	switch {
	case !ok || !features.AuthFeatureOn(AuthFeatureEnclaves):
		return RemoteHarnessDeniedByFeature
	case self.HasDocument():
		return RemoteHarnessDeniedByPolicy
	}
	return ""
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
