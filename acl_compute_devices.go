// Device-local attach authorization: a person's own Bot sessions on their other devices (QD-1417, QD-2006).
// A network with no access policy allows it. One with a policy allows it where the
// policy holds an attach rule for the caller, which a Team's starting document does
// (owner decision 1144). A positive decision grants only the Harness RPC endpoint.
// It creates no SSH rule in the signed projection and grants nothing to a general login.

package sidecar

import (
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What keeps the member's devices from each other's Harness on this network, whichever devices they are.
const (
	// The network does not have the enclaves feature on.
	RemoteHarnessDeniedByFeature = "enclaves_off"
	// The network's access policy has no attach rule for this device.
	RemoteHarnessDeniedByPolicy = "access_policy"
	// One of the two isn't a standing device of a person: suspended, removed, tagged or not let in yet.
	RemoteHarnessDeniedByDevice = "device_not_standing"
)

// Whether the implicit owners rule or the policy's attach rule covers this exact
// device-to-device Harness RPC. The endpoint still checks the command, both SSH keys, the
// verified flow principal and the signed origin for this exchange.
func (self *AclState) AllowsDeviceHarnessAttach(source AclSubject, destination AclSubject, user string, now time.Time) bool {
	if self == nil || user != "agent" || source.Id == destination.Id || self.deviceHarnessDeniedBy(source, now) != "" {
		return false
	}
	member := self.harnessDeviceMember(source, now.UnixMilli())
	return member != (Id{}) && member == self.harnessDeviceMember(destination, now.UnixMilli())
}

// What keeps source from its person's other devices, a RemoteHarnessDeniedBy id, or "" where nothing does. A source that
// isn't a person's standing device is refused for that, so the policy isn't named for it.
func (self *AclState) deviceHarnessDeniedBy(source AclSubject, now time.Time) string {
	features, ok := self.view.(aclAuthFeatureView)
	switch {
	case !ok || !features.AuthFeatureOn(AuthFeatureEnclaves):
		return RemoteHarnessDeniedByFeature
	case self.harnessDeviceMember(source, now.UnixMilli()) == (Id{}):
		return RemoteHarnessDeniedByDevice
	case self.HasDocument() && !self.attachRuleFor(source, now):
		return RemoteHarnessDeniedByPolicy
	}
	return ""
}

// As deviceHarnessDeniedBy, for one of the person's other devices, which may not stand itself.
func (self *AclState) deviceHarnessTargetDeniedBy(source AclSubject, target AclSubject, now time.Time) string {
	by := self.deviceHarnessDeniedBy(source, now)
	if by == "" && self.harnessDeviceMember(target, now.UnixMilli()) == (Id{}) {
		return RemoteHarnessDeniedByDevice
	}
	return by
}

// Whether the policy holds an attach rule with source in its src. A row counts only in the one form a compile writes for
// it: attach alone, on autogroup:self alone, and nothing more, so a row this build doesn't know gives nothing.
func (self *AclState) attachRuleFor(source AclSubject, now time.Time) bool {
	resolved := self.resolve(&source, now.UnixMilli())
	for i := range self.rules {
		rule := &self.rules[i]
		if rule.allows(protocol.AclAction_ACL_ACTION_ATTACH) && self.inSrc(&resolved, rule) && proto.Equal(rule.row, &protocol.AclRule{
			RuleId: rule.row.GetRuleId(), SrcAtoms: rule.row.GetSrcAtoms(), Targets: aclAttachTargets,
			Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_ATTACH)},
		}) {
			return true
		}
	}
	return false
}

// What an attach rule's dst compiles to: autogroup:self.
var aclAttachTargets = []*protocol.AclTarget{{Atom: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()}}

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
