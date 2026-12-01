//go:build !ios_extension && !sidecar_http

// Enclaves and the agents repo (DESIGN-COMPUTE §20.4's what an enclave reaches, §11.4, §11.7's step 8, D-SKILL-10,
// CO-43; SKILL-M14-01): an agents' enclave is one of its sponsor's devices, so its agents read and write the member's
// agents repo as the member's other agents do, and every reader holds their paths to an incarnation of that enclave.
//
//	identity  an enclave is its line of incarnations: each one tagged sidecar carrying capability bit 3, its admission
//	          naming the sponsor's member_id beside the enclave's tags, tag:enclave and tag:enclave-<id> (§11.4). Its
//	          tags are what lasts, so a reader takes an incarnation's tag ids, with its sponsor, as the enclave's
//	          identity (AgentsEnclave), never a card's host text; before the network's enclaves feature no admission
//	          carries bit 3 and nothing here reads as an enclave's
//
// On the compute legs. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"slices"
)

// An agents' enclave as a reader knows it from one incarnation's admission: see the file header.
type AgentsEnclave struct {
	// The enclave's tags, as the incarnation's admission carries them, sorted: the same for every incarnation.
	TagIds []Id
	// The member whose agents' enclave it is, the admission's member_id beside its tags.
	SponsorId Id
}

// Whether other is the same enclave: the same sponsor and the same tags.
func (self *AgentsEnclave) Same(other *AgentsEnclave) bool {
	if self == nil || other == nil || self.SponsorId != other.SponsorId || len(self.TagIds) != len(other.TagIds) {
		return false
	}
	for i, tagId := range self.TagIds {
		if tagId != other.TagIds[i] {
			return false
		}
	}
	return true
}

// Whether signer is an incarnation of memberId's own agents' enclave.
func agentsOwnEnclave(authority AgentsAuthority, memberId Id, signer Id) bool {
	enclave, found := authority.EnclaveOf(signer)
	return found && enclave.SponsorId == memberId
}

// A message version's verdict with the member's own enclave counted (§20.7's trust row (b), IC-12, CO-43, Q-HARN-10):
// judge's, and where that reads untrusted only because its signer is no untagged device, an untainted run of the
// member's own agents' enclave whose from holds reads (b), since that enclave's Harness keeps its runs' taint outside
// the agents' container as a device's does (§11.10). Another member's enclave, a tainted run there and a from that
// does not hold stay untrusted.
func (self *AgentsClient) judgeWithEnclaves(place *agentsPlace, judge *agentMessageJudge, message *AgentMessage, signer Id,
	provenance *EvsPushProvenance) *AgentMessageTrust {
	trust := judge.judge(message, signer, provenance)
	if trust.Class != AgentMessageTrustUntrusted || !trust.FromVerified || message.From.Person || message.From.Support {
		return trust
	}
	if provenance == nil || provenance.Tainted || provenance.Imported || provenance.Refused || provenance.State != EvsProvenanceVerified {
		return trust
	}
	if message.From.MemberId != place.memberId || !agentsOwnEnclave(place.authority, place.memberId, signer) {
		return trust
	}
	trust.Class = AgentMessageTrustMemberRun
	return trust
}

// The enclave a sidecar's admission makes it an incarnation of: capability bit 3, a member beside its tags, revoked
// or not, since a card a revoked incarnation wrote still names its enclave. False for any other admission.
func agentsEnclaveOfSidecar(sidecar *AclSidecar) (*AgentsEnclave, bool) {
	if sidecar == nil || sidecar.Row == nil || !configRowEnclave(sidecar.Row) || sidecar.MemberId == (Id{}) || len(sidecar.TagIds) == 0 {
		return nil, false
	}
	tagIds := slices.Clone(sidecar.TagIds)
	slices.SortFunc(tagIds, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
	return &AgentsEnclave{TagIds: slices.Compact(tagIds), SponsorId: sidecar.MemberId}, true
}
