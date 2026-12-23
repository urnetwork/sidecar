// The sponsor's device reports step 9 separately from the relay's
// provisioning milestones (§11.6 and §11.7).
package computeservice

import (
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One verified device observation. An agents' device must also have matched
// the registered and presented host key against this boot's expected key.
// No key, evidence, quote or provisioning material goes to the broker here.
type EnclaveReadinessReport struct {
	Ref             EnclaveIncarnation
	Role            protocol.EnclaveRole
	BootstrapSha256 [sha256.Size]byte
	Health          sidecar.EnclaveReadiness
	HostKeyVerified bool
}

// Bind the reporting device to the guard's caller, separate from its report.
type enclaveReadiness struct {
	sponsorSidecarId sidecar.Id
	report           EnclaveReadinessReport
}

// Accept only the device that did the provisioning. Community's log is
// local and the verified caller is its one member's sidecar. The other
// tiers require the current untagged consented admission. An agents'
// enclave's incarnation is no such device. An agent-only network's born
// enclave is that network's ordinary first device (DESIGN-MCP.md §51.6), so
// it reports itself, and as its sponsor its successor.
func (self *EnclaveOrchestrator) Ready(ctx context.Context, caller *ComputeCaller, report EnclaveReadinessReport) (*EnclaveRecord, error) {
	if caller == nil || caller.NetworkId != report.Ref.NetworkId || caller.SidecarId == (sidecar.Id{}) ||
		caller.MemberId == (sidecar.Id{}) || caller.Tagged() || caller.EnclaveIncarnation || caller.ReadOnly ||
		caller.Ephemeral || caller.DelegationAdmitted || !caller.Community && !caller.Consented {
		return nil, ErrEnclaveInvalid
	}
	born, err := self.bornReport(ctx, caller, report.Ref)
	if err != nil {
		return nil, err
	}
	ready := &enclaveReadiness{sponsorSidecarId: caller.SidecarId, report: report}
	if born {
		if err := self.bornJoins(ctx, ready); err != nil {
			return nil, err
		}
	}
	return self.transition(ctx, report.Ref, enclaveRunning, ready)
}

// Check under the same fence as the first running event. No pending mail
// grant, DNS publication, or Team notice delays an indexer's billing.
func (self *enclaveReadiness) matches(record *EnclaveRecord) bool {
	return self != nil && self.sponsorSidecarId == record.SponsorSidecarId &&
		self.report.Ref == record.Ref && self.report.BootstrapSha256 == record.BootstrapSha256 &&
		self.report.Role == record.Role && self.report.Health.RoleReady(record.Role) &&
		(record.Role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS || self.report.HostKeyVerified)
}
