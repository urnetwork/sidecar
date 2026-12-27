//go:build sidecar_testhooks

// What a test outside this package needs of a keeper's start, which only a verified request makes (enclaveAuthorizeLaunch).
// No release build has it.

package computeservice

import (
	"github.com/urnetwork/sidecar/model"
)

// Makes request a keeper's start, as the route leaves one it verified.
func KeeperLaunchForTest(request *EnclaveLaunchRequest) {
	request.Authorization, request.ApprovedAction, request.ReserveMonth = nil, nil, nil
	request.keeperRestart, request.Kept = true, true
}

// Gives the orchestrator's own store the ledger that a keeper's start is judged by, as the installation does.
func (self *EnclaveOrchestrator) BalanceLedgerForTest(ledger *model.ComputeLedgerSettings) {
	self.store.(*EnclaveStore).balanceSettings = ledger
}
