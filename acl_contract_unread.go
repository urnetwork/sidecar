//go:build !sidecar_http && !ios_extension

// What the contract gate answers a network that keeps no policy, where the gate can't tell that it keeps none: its heads
// snapshot has not loaded, or the caller's query read no facts of an end. The gate alone refuses then, since any network
// might have a head row (acl_contract.go), and a server that opened it too early would refuse every customer's
// connection. So its caller asks for the one network's own head row, and takes this verdict where there is none
// (R-ACL-8: today's path; owner decision 1593). A network with a head row stays refused.

package sidecar

// Whether the verdict refuses for want of the heads snapshot or of an end's facts, and by no rule of a network.
func (self AclContractVerdict) Unread() bool {
	if self.Outcome != AclContractRefuse || self.NetworkId != (Id{}) {
		return false
	}
	return self.Reason == AclContractReasonHeadsUnknown || self.Reason == AclContractReasonSubjectUnknown
}

// The verdict of a request whose source's network has no head row, whatever the snapshot holds: what Decide answers it
// once the snapshot is there, a share aside, and uncounted.
func AclContractWithoutPolicy(request *AclContractRequest) AclContractVerdict {
	return aclContractNoPolicy(request)
}

// The view of a network that has no head row, whatever the snapshot holds: its peer lists go out whole.
func AclPeerViewWithoutPolicy() AclPeerView {
	return AclPeerView{Listing: AclPeerListingUnfiltered}
}
