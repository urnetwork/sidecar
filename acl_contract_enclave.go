//go:build !sidecar_http && !ios_extension

// The contract gate's reading of an agents' enclave (acl_contract.go). Its row carries a member and tags at once, so it
// has no subject class and every other check of the policy refuses it (hardDeny). Read so, no connection with a cloud
// computer could stand where the gate is open: no SSH, no Harness link, no provider's exit. What it may have:
//
//	a device to it      data for a standing device of its own sponsor, and for another member's device while a grant that
//	                    the sponsor gave for that device lasts (§16.2's `ssh`). Who may do what over it is the
//	                    enclave's to judge, at its SSH server, its Harness and its bridge, which lets that device to the
//	                    one port alone (harnessReach)
//	it to a device      a reply to such a connection, and otherwise a control contract, as between any two admitted
//	                    sidecars that don't reach one another; what rides it is the receiver's to judge
//	it to a provider    as its egress row says (§17.8): none under exits and none
//
// All of it while its admission stands with its sponsor's consent (harnessEnclaveMember).

package sidecar

import "time"

// The hard deny the gate reads for a resolved subject: the state's, but none for an agents' enclave that stands.
func (self *AclState) contractDeny(resolved *aclResolved, nowMs int64) AclReason {
	if resolved.deny == AclReasonUnadmitted && resolved.sidecar != nil && resolved.subject.Deny == 0 && self.contractEnclaveSponsor(resolved.sidecar, nowMs) != (Id{}) {
		return 0
	}
	return resolved.deny
}

// The live sponsor of a sidecar that is an agents' enclave standing at nowMs, zero for any other. The first test keeps
// the check of every other sidecar at a map read less.
func (self *AclState) contractEnclaveSponsor(sidecar *aclSidecarState, nowMs int64) Id {
	if sidecar.valid || !configRowEnclave(sidecar.facts.Row) {
		return Id{}
	}
	return self.harnessEnclaveMember(AclSidecarSubject(sidecar.id), time.UnixMilli(nowMs))
}

// Whether the source device reaches an agents' enclave (the file header), a decision no rule of the policy carries.
func (self *AclState) contractReachesEnclave(source *aclResolved, destination *aclResolved, nowMs int64) bool {
	if source.deny != 0 || source.sidecar == nil || destination.sidecar == nil || destination.subject.Deny != 0 {
		return false
	}
	sponsor := self.contractEnclaveSponsor(destination.sidecar, nowMs)
	if sponsor == (Id{}) {
		return false
	}
	if self.harnessDeviceMember(*source.subject, nowMs) == sponsor {
		return true
	}
	return len(self.requestedReach(*source.subject, *destination.subject, time.UnixMilli(nowMs))) != 0
}

// Whether a sidecar stands for a control contract: admitted under no hard deny, or an agents' enclave that stands.
func (self *AclState) contractStands(sidecar *aclSidecarState, nowMs int64) bool {
	return sidecar != nil && (sidecar.hardDeny(nowMs) == 0 || self.contractEnclaveSponsor(sidecar, nowMs) != (Id{}))
}
