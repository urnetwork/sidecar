// Device-local attach authorization between a member's own devices (QD-1417, QD-2006).
// A network with no access policy allows it. One with a policy allows it where the
// policy holds an attach rule for the caller, which a Team's starting document does
// (owner decision 1144), and never where its compute block turns it off
// (harness.own_devices).
// A positive decision grants only the Harness RPC endpoint. It creates no SSH
// rule in the signed projection and grants nothing to a general login.
// A device paired with this island's own (capability bit 5, D-ACL-29) takes the
// attach as the member's device, in both directions and under the same rule. Two
// paired devices are nothing to one another here.

package sidecar

import (
	"errors"
	"slices"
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

// Why a device that was admitted in a member's name, by an Admin, has none of the member's agents, terminals or own
// devices, nor their vault and the model settings in it: the member has not consented to it (DESIGN §8.5). The person
// reads it at that device, with what to do.
var ErrDeviceUnconsented = errors.New("the person this device was admitted for has not confirmed it as theirs: they approve it under Approvals on a device they already use, or there with ur approve")

// Whether the own-device default or the policy's attach rule covers this exact
// device-to-device Harness RPC. The endpoint still checks the command, both SSH keys, the
// verified flow principal and the signed origin for this exchange.
func (self *AclState) AllowsDeviceHarnessAttach(source AclSubject, destination AclSubject, user string, now time.Time) bool {
	if self == nil || user != "agent" || source.Id == destination.Id || self.deviceHarnessDeniedBy(source, now) != "" {
		return false
	}
	from, fromPaired := self.harnessAttachMember(source, now.UnixMilli())
	to, toPaired := self.harnessAttachMember(destination, now.UnixMilli())
	return from != (Id{}) && from == to && !(fromPaired && toPaired)
}

// What keeps source from its person's other devices, a RemoteHarnessDeniedBy id, or "" where nothing does. A source that
// isn't a person's standing device is refused for that, so the policy isn't named for it.
func (self *AclState) deviceHarnessDeniedBy(source AclSubject, now time.Time) string {
	features, ok := self.view.(aclAuthFeatureView)
	switch {
	case !ok || !features.AuthFeatureOn(AuthFeatureEnclaves):
		return RemoteHarnessDeniedByFeature
	case !self.harnessAttaches(source, now):
		return RemoteHarnessDeniedByDevice
	case self.ComputeRows().GetOwnDeviceAttachOff() || self.HasDocument() && !self.attachRuleFor(source, now):
		return RemoteHarnessDeniedByPolicy
	}
	return ""
}

// Whether the subject stands as a member's device, or as one paired with theirs.
func (self *AclState) harnessAttaches(subject AclSubject, now time.Time) bool {
	member, _ := self.harnessAttachMember(subject, now.UnixMilli())
	return member != (Id{})
}

// As deviceHarnessDeniedBy, for one of the person's other devices, which may not stand itself.
func (self *AclState) deviceHarnessTargetDeniedBy(source AclSubject, target AclSubject, now time.Time) string {
	by := self.deviceHarnessDeniedBy(source, now)
	if by == "" && !self.harnessAttaches(target, now) {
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
		if rule.allows(protocol.AclAction_ACL_ACTION_ATTACH) && self.inAttachSrc(&resolved, rule) && proto.Equal(rule.row, &protocol.AclRule{
			RuleId: rule.row.GetRuleId(), SrcAtoms: rule.row.GetSrcAtoms(), Targets: aclAttachTargets,
			Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_ATTACH)},
		}) {
			return true
		}
	}
	return false
}

// Whether an attach rule's src names the source. A paired device takes the rule by its member's atoms, which srcRules
// keeps for reach rules alone (D-ACL-29).
func (self *AclState) inAttachSrc(resolved *aclResolved, rule *aclRule) bool {
	if resolved.sidecar == nil || !resolved.sidecar.paired {
		return self.inSrc(resolved, rule)
	}
	return slices.ContainsFunc(rule.srcAtoms, func(atomIndex int32) bool { return slices.Contains(resolved.sidecar.atoms, atomIndex) })
}

// What an attach rule's dst compiles to: autogroup:self.
var aclAttachTargets = []*protocol.AclTarget{{Atom: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()}}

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
