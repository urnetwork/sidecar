package sidecar

import (
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An enclave as the holder of the network's store (owner decision 1620). It takes the store, or gives it up, only in a
// move of the storage that a person agreed to (IndexerDesignation.home), whose other end is an Owner's own device: that
// one pushes everything in and keeps its copy until the enclave has proven a restart, or fetches everything out
// (storage_push_enclave.go, enclave_store_leave.go). Never from one enclave into another, and no Team's: an enclave's disk
// opens for none (EnclaveCloudStore.indexerHolds), so the name would leave the storage at a store that stays closed.

const (
	indexerStoreRefusedEnclaveMove = "an enclave takes the network's storage, or gives it up, only as the storage is moved (ur storage move)"
	indexerStoreRefusedEnclaves    = "the storage moves from one enclave into another only by way of one of your own devices"
	indexerStoreRefusedTeamEnclave = "a Team's storage can't be in an enclave"
)

// Whether this build can bring a store into an enclave.
var enclaveStoreMoves = func() bool { return false }

// Judges a store designation of subjectId that has an enclave at one end: into says that it stands as a move into one,
// and refused why it doesn't. Neither for every other designation, and for the way out of an enclave, whose subject is
// judged as that of every other move.
func (self *ConfigState) checkStoreEnclaves(designation *IndexerDesignation, subjectId Id, nowMs int64) (into bool, refused string) {
	indexer, designated := self.StoreIndexer()
	if designated && indexer.SidecarId == subjectId {
		return false, ""
	}
	_, enclave := ConfigRowEnclaveAdmission(self.SidecarRow(subjectId))
	if enclave && self.teamNetwork() {
		return false, indexerStoreRefusedTeamEnclave
	}
	if !designated {
		return false, ""
	}
	_, holderEnclave := ConfigRowEnclaveAdmission(self.SidecarRow(indexer.SidecarId))
	switch {
	case !enclave && !holderEnclave:
		return false, ""
	case !designation.home:
		return false, indexerStoreRefusedEnclaveMove
	case enclave && holderEnclave:
		return false, indexerStoreRefusedEnclaves
	case holderEnclave:
		return false, ""
	}
	if _, ok := self.anyMemberDevice([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: indexer.SidecarId}}, nowMs, func(_ Id, _ Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER
	}); !ok || configRowPaired(self.SidecarRow(indexer.SidecarId)) {
		return false, indexerStoreRefusedMover
	}
	return true, ""
}
