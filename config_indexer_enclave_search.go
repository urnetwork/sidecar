// The sole exception to the ordinary E5 answering device (QD-2174).
// An indexer's mailbox seat never makes it its grantor's device.
package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Search has no trusted observation that a replacement has begun receiving.
// While two incarnations stand, wait for the handoff and revocation.
func (self *ConfigState) enclaveSearchDesignation(nowMs int64, services func(ConfigIndexer) ([]protocol.IndexerService, bool)) (Id, bool) {
	if self == nil || services == nil || !self.AuthFeatureOn(AuthFeatureEnclaves) {
		return Id{}, false
	}
	nowMs = max(self.timeMs, nowMs)
	designation, ok := self.EnclaveIndexer(nowMs, 0, nil)
	if !ok || !designation.HasRunning || len(designation.Incarnations) != 1 || designation.Incarnations[0] != designation.Running {
		return Id{}, false
	}
	id := designation.Running
	row, standing := self.standingSidecar(id, nowMs)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(designation.EnclaveId) || row.GetEphemeral() || configRowReadOnly(row) {
		return Id{}, false
	}
	acl, err := self.Acl()
	if err != nil || acl.Suspended(id) {
		return Id{}, false
	}
	offered, opened := services(designation.Indexer())
	if !opened || !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_SEARCH) {
		return Id{}, false
	}
	return id, true
}

// Both endpoints require the exact owner and incarnation. A grant to a
// group, a tag, a different device or a later admission cannot be used.
// The live ACL result also covers explicit denials and share withdrawals.
func (self *ConfigState) enclaveSearchSeat(acl *AclState, indexer, searcher, repoId Id, nowMs int64) bool {
	nowMs = max(nowMs, self.timeMs)
	repo := acl.repos[repoId]
	if repo == nil || repo.kind != protocol.RepoKind_REPO_KIND_MAILBOX || repo.ownerId == (Id{}) || indexer == searcher || !acl.ConsentedFor(searcher, repo.ownerId) {
		return false
	}
	requester, ok := self.standingSidecar(searcher, nowMs)
	if !ok || !configRowMemberDevice(requester) || acl.Suspended(searcher) || acl.Suspended(repo.ownerId) {
		return false
	}
	row, ok := self.standingSidecar(indexer, nowMs)
	admission, enclave := ConfigRowEnclaveAdmission(row)
	if !ok || !enclave || admission.Agents || row.GetNotAfter() <= nowMs {
		return false
	}
	now := time.UnixMilli(nowMs)
	for _, device := range []Id{searcher, indexer} {
		access := acl.EvsAccess(AclSidecarSubject(device), repoId, AclTokenAudienceEvs, now)
		if !access.Allowed || !access.Rights.Has(AclEvsRead) {
			return false
		}
	}
	for _, seat := range repo.shares {
		if self.currentEnclaveSearchShare(acl, seat, indexer, repo.ownerId, nowMs, row.GetNotAfter()) {
			return true
		}
	}
	return false
}

// A direct, live and bounded seat. A revoked signer never speaks for
// the owner here, including for a share whose deadline is still ahead.
func (self *ConfigState) currentEnclaveSearchShare(acl *AclState, seat aclRepoShare, indexer, owner Id, nowMs, expiresMs int64) bool {
	if !seat.valid || seat.subject != indexer || seat.expiresMs <= nowMs || seat.expiresMs > expiresMs {
		return false
	}
	signer, err := IdFromBytes(seat.row.GetSigner())
	if err != nil || !acl.ConfigSigner(signer, owner) || acl.Suspended(signer) {
		return false
	}
	_, standing := self.standingSidecar(signer, nowMs)
	return standing
}
