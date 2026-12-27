//go:build !sidecar_http && !ios_extension

// §8.11's cross-network share as the contract gate reads it (D-ACL-10, R-ACL-1, R-ACL-6, I-5; §6.10.1 item 4). A
// non-companion contract from a subject a of network Y to a sidecar b of network X is covered by a share when both of
// its halves hold, each read from its own network's verified state, so neither network's groups reach the other:
//
//	Y's half   reach(a, network:X) in Y's state: a dial or route rule of Y's whose src holds a and whose targets
//	           name X (Y grants its subjects dial on network:X)
//	X's half   reach(network:Y, b) in X's state: a dial or route rule of X's whose src names network:Y and that
//	           reaches b (X grants network:Y a resource, with an admin's approval, owner decision 74)
//
// Access is their intersection. Y's half is the one this gate enforces for Y (Y's routers check it too); X's provider
// checks X's half again per flow against the verified source network and the share (§17.9), and verifies only that a
// current reader of Y's config signed, never Y's per-subject grant (CC-05, disclosed): a Y reader that Y's policy
// denies reaches X's granted targets only on a contract the operator mints, still within X's grant.
//
// A covered pair is answered class data with Reason share, before the Public rule's egress and declared refusals,
// which a share is not: its contract is FriendsAndFamily toward a marked sidecar, never Public. CreateContract settles
// it so only when the relationship is Public and the destination client is a sidecar's own (model.AclShareBetween),
// never for an sdk device client, which advertises FriendsAndFamily whenever it provides Public, and it is never
// normalized to Network.
//
// A network whose policy is its own devices' (owner decision 816, D-ACL-26) has no half here to read: api holds none of
// its rows. Its half is then api's share row, active once Y accepted X's invite and gone when either ends the share, with
// what that network's admin's device signed of the share, which names the device and an end (owner decision 1593), and
// the half of the other network, where api holds its policy, still stands or falls by its rows (shareRowDecides). The
// gate reads no Postgres, so its verdict says that the row decides (NeedsShareRow) and CreateContract reads it.
//
// What leaves a pair uncovered, so the Public rule decides it: a companion (a share's reply rides its forward
// contract's companion, which the Public rule passes), an end the facts cannot tell, a destination that is no bound
// sidecar, a destination network with no loaded state, which is asked to load, a hard-denied end at either state, and
// either half missing. Rows name a remote network only by its id, and two kinds of rule do:
// a standing document grant naming network:<net>, and a share's requested grant once its GrantActivate folds
// (acl_grant.go; the owner's answer to acl-m6-03-share-grant-subject, QD-820). Such a grant's action names the other
// network in share_network_id, a requests rule whose src is network:* or network:<net> takes it, the implicit
// document's shares rule among them, and with an admin's approval X's fold writes a rule whose src is network:Y's
// atom, and Y's a rule whose target is network:X. A requests rule's network:* itself still names no network in
// rows: it is what a share's ask is matched against, never a src any subject holds.
//
// Reads two maps and two states and allocates nothing, as the rest of Decide.

package sidecar

import (
	"time"
)

// The share half of Decide for a non-companion between two networks, sourceState being the source network's: a share
// verdict and true when both halves hold, false to leave the pair to the Public rule and withShareRow.
func (self *AclContractGate) decideShare(request *AclContractRequest, sourceState *AclState, heads map[Id]uint64, nowMs int64) (AclContractVerdict, bool) {
	source, destination := &request.Source, &request.Destination
	if request.Companion || !destination.Known || destination.SidecarId == (Id{}) || !destination.SidecarHeld {
		return AclContractVerdict{}, false
	}
	sourceNetworkId, destinationNetworkId := source.NetworkId, destination.NetworkId
	if destinationNetworkId == (Id{}) || destinationNetworkId == sourceNetworkId {
		return AclContractVerdict{}, false
	}
	if _, found := heads[destinationNetworkId]; !found {
		// a network with no config repo holds no projection, so no grant of its: withShareRow has the pair
		return AclContractVerdict{}, false
	}
	snapshot, status := self.states.State(destinationNetworkId)
	if status != AclGateLoaded || snapshot == nil || snapshot.Acl == nil {
		self.states.Changed(destinationNetworkId)
		return AclContractVerdict{}, false
	}
	sourceSubject, sourceKnown := source.subject()
	destinationSubject, destinationKnown := destination.subject()
	if !sourceKnown || !destinationKnown {
		return AclContractVerdict{}, false
	}
	return sourceState.shareCovers(sourceNetworkId, &sourceSubject, snapshot.Acl, destinationNetworkId, &destinationSubject, nowMs)
}

// verdict, the rule's own for a pair of two networks, marked where api's share row still has to say whether the pair is a
// share's (NeedsShareRow). sourceState is the source network's state, nil where its policy is its own devices'.
func (self *AclContractGate) withShareRow(request *AclContractRequest, sourceState *AclState, heads map[Id]uint64, nowMs int64, verdict AclContractVerdict) AclContractVerdict {
	verdict.shareRow, verdict.shareRowDestination = self.shareRowDecides(request, sourceState, heads, nowMs)
	verdict.shareRowSource = verdict.shareRow && sourceState == nil
	return verdict
}

// Whether api's share row alone can say that the pair is a share's (owner decision 816, D-ACL-26): the policy of one of
// its networks, or of both, is its own devices', so api holds no half of theirs to read, and the half of the one whose
// policy api does hold stands. The other checks are decideShare's: a non-companion toward a bound sidecar of another
// network, both ends told and neither hard-denied. destinationAtHome is whether the destination's network is one whose
// half api doesn't hold.
func (self *AclContractGate) shareRowDecides(request *AclContractRequest, sourceState *AclState, heads map[Id]uint64, nowMs int64) (decides bool, destinationAtHome bool) {
	source, destination := &request.Source, &request.Destination
	if request.Companion || !destination.Known || destination.SidecarId == (Id{}) || !destination.SidecarHeld ||
		destination.NetworkId == (Id{}) || destination.NetworkId == source.NetworkId {
		return false, false
	}
	sourceSubject, sourceKnown := source.subject()
	destinationSubject, destinationKnown := destination.subject()
	if !sourceKnown || !destinationKnown || sourceSubject.Deny != 0 || destinationSubject.Deny != 0 {
		return false, false
	}
	var destinationState *AclState
	if _, found := heads[destination.NetworkId]; found {
		snapshot, status := self.states.State(destination.NetworkId)
		switch {
		case status == AclGateLocalStore:
			// its head row stands until the grace pass, as decide says of a source's
			self.states.Changed(destination.NetworkId)
		case status != AclGateLoaded || snapshot == nil || snapshot.Acl == nil:
			self.states.Changed(destination.NetworkId)
			return false, false
		default:
			destinationState = snapshot.Acl
		}
	}
	if sourceState != nil && destinationState != nil {
		// decideShare read both halves
		return false, false
	}
	if sourceState != nil && !sourceState.contractReach(&sourceSubject, &AclSubject{Kind: AclSubjectRemote, Id: destination.NetworkId}, false, nowMs).Allowed {
		return false, false
	}
	if destinationState == nil {
		return true, true
	}
	return destinationState.contractReach(&AclSubject{Kind: AclSubjectRemote, Id: source.NetworkId}, &destinationSubject, false, nowMs).Allowed, false
}

// Whether the verdict stands only until CreateContract has asked whether api's share row binds the source's network, as
// the invited one, to the destination's (§8.10's Community paragraph: a share's contract with a network whose policy is
// its own devices' checks that row, the provider's check of the verified delegation standing). Taken as it is, it is
// the verdict of a pair no share covers.
func (self AclContractVerdict) NeedsShareRow() bool {
	return self.shareRow
}

// Whose half of a NeedsShareRow pair no policy at api holds, the source's network's or the destination's: what that
// network signed of the share stands for it (protocol/bridge's share_statement.go; owner decision 1593).
func (self AclContractVerdict) ShareRowHalves() (source bool, destination bool) {
	return self.shareRowSource, self.shareRowDestination
}

// The verdict of NeedsShareRow once the row is read: a share where it binds the two networks, else the rule's own. Any
// other verdict is itself.
func (self AclContractVerdict) ShareRow(binds bool) AclContractVerdict {
	if !self.shareRow {
		return self
	}
	self.shareRow, self.shareRowSource, self.shareRowDestination = false, false, false
	if !binds {
		return self
	}
	return AclContractVerdict{Outcome: AclContractAllow, Class: AclContractClassData, Reason: AclContractReasonShare, NetworkId: self.NetworkId}
}

// Both halves of a share from source of sourceNetworkId, whose state this is, to destination of destinationNetworkId,
// whose state destinationState is.
func (self *AclState) shareCovers(
	sourceNetworkId Id,
	source *AclSubject,
	destinationState *AclState,
	destinationNetworkId Id,
	destination *AclSubject,
	nowMs int64,
) (AclContractVerdict, bool) {
	outbound := self.contractReach(source, &AclSubject{Kind: AclSubjectRemote, Id: destinationNetworkId}, false, nowMs)
	if !outbound.Allowed {
		return AclContractVerdict{}, false
	}
	inbound := destinationState.contractReach(&AclSubject{Kind: AclSubjectRemote, Id: sourceNetworkId}, destination, false, nowMs)
	if !inbound.Allowed {
		return AclContractVerdict{}, false
	}
	return AclContractVerdict{
		Outcome:       AclContractAllow,
		Class:         AclContractClassData,
		Reason:        AclContractReasonShare,
		NetworkId:     sourceNetworkId,
		Decision:      outbound,
		ShareDecision: inbound,
	}, true
}

// Whether a share covered the contract (§8.11): a verdict CreateContract settles as FriendsAndFamily toward a marked
// sidecar, its Decision Y's half and its ShareDecision X's.
func (self AclContractVerdict) Shared() bool {
	return self.Outcome == AclContractAllow && self.Reason == AclContractReasonShare
}

// §8.11's share between subjects of two networks, each half on its own network's state: what the gate's share half
// answers, for a caller that holds both states itself (a test, a bridge compile's check). Hard denies at either state
// refuse it.
func AclShareReach(sourceState *AclState, sourceNetworkId Id, source AclSubject, destinationState *AclState, destinationNetworkId Id, destination AclSubject, now time.Time) (outbound AclDecision, inbound AclDecision) {
	nowMs := now.UnixMilli()
	outbound = sourceState.contractReach(&source, &AclSubject{Kind: AclSubjectRemote, Id: destinationNetworkId}, false, nowMs)
	if !outbound.Allowed {
		return outbound, AclDecision{}
	}
	inbound = destinationState.contractReach(&AclSubject{Kind: AclSubjectRemote, Id: sourceNetworkId}, &destination, false, nowMs)
	return outbound, inbound
}
