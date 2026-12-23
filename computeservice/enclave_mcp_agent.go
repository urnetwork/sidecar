// An agent-only network's MCP enclave acting for itself (DESIGN-MCP.md §51.6, §51.7; D-AG-4, D-AG-5; AGENT-7, AGENT-8).
// Such a network has no device beside its enclave, so there, and only there, the broker takes from the enclave what a
// sponsor's device gives everywhere else:
//
//	born        the born incarnation, the network's first device, reports itself running. It is bound to its row's
//	            sidecar, enclave and first incarnation, and by the lifecycle row to its bootstrap hash and to being its
//	            own sponsor. No device checked its evidence and no sealed bundle came to it, so its report also stands
//	            for the relay's three milestones before running. It counts only once the room took B with its own token
//	            (attesting), and within that state's timeout
//	successor   the running incarnation launches its successor, another enclave of the network, on its own call: the
//	            exact B, shape, price and egress it names and nothing else, never with a month's reserve
//	            (enclave_approval.go). It is the successor's sponsor, so it checks the evidence, seals the bundle and
//	            reports it running as a sponsor's device does, and that report ends the replacement
//	standing    both launches carry the recheck an installed broker asks for before it holds money or makes a room: the
//	            network is still agent-only, with a live Team plan and Cathedral's disclosure acknowledged, and its row
//	            still names exactly this launch
//
// Once a person attaches the network is no longer agent-only, on the row and at the account, and all of it is refused.

package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Whose report an enclave's own incarnation brings.
type enclaveAgentReportKind int

const (
	// a sponsor's device's, or one no enclave may bring
	enclaveAgentReportNone enclaveAgentReportKind = iota
	// the born incarnation's own
	enclaveAgentReportBorn
	// the running incarnation's, of its successor
	enclaveAgentReportSuccessor
)

// What the orchestrator asks of the MCP enclave's broker, which alone reads the network's row. *McpEnclaveBroker is it.
type enclaveAgentReports interface {
	// Whose report of ref caller brings: one the network's row names, in an agent-only network.
	agentReport(ctx context.Context, caller *ComputeCaller, ref EnclaveIncarnation) (enclaveAgentReportKind, error)
	// The successor ref runs, so the row names it and its predecessor is removed.
	replaced(ctx context.Context, ref EnclaveIncarnation) error
}

// See enclaveAgentReports. None where this broker keeps no MCP enclave.
func (self *EnclaveOrchestrator) agentReport(ctx context.Context, caller *ComputeCaller, ref EnclaveIncarnation) (enclaveAgentReportKind, error) {
	if self.agentReports == nil {
		return enclaveAgentReportNone, nil
	}
	return self.agentReports.agentReport(ctx, caller, ref)
}

// Takes a born incarnation from the B it fetched to joining, on the report that already names its room. A report that
// does not match, or one before the room took its B, changes nothing.
func (self *EnclaveOrchestrator) bornJoins(ctx context.Context, ready *enclaveReadiness) error {
	record, err := self.store.Read(ctx, ready.report.Ref)
	if err != nil {
		return err
	}
	if !ready.matches(record) || record.State < enclaveAttesting {
		return ErrEnclaveConflict
	}
	for state := record.State + 1; state <= enclaveJoining; state++ {
		if _, err := self.Transition(ctx, record.Ref, state); err != nil {
			return err
		}
	}
	return nil
}

// Whether the row still stands for the birth that born was claimed by.
func (self *McpEnclaveRow) birth(born *McpEnclaveRow) bool {
	return self.EnclaveId == born.EnclaveId && self.Incarnation == 1 && self.SidecarId == born.SidecarId &&
		self.BirthKey == born.BirthKey && self.BirthKey != ([sha256.Size]byte{})
}

// See enclaveAgentReports.
func (self *McpEnclaveBroker) agentReport(ctx context.Context, caller *ComputeCaller, ref EnclaveIncarnation) (enclaveAgentReportKind, error) {
	if caller == nil || caller.NetworkId != ref.NetworkId {
		return enclaveAgentReportNone, nil
	}
	row, err := self.store.Read(ctx, ref.NetworkId)
	if errors.Is(err, ErrMcpEnclaveNotFound) {
		return enclaveAgentReportNone, nil
	}
	if err != nil {
		return enclaveAgentReportNone, err
	}
	kind := enclaveAgentReportNone
	switch {
	case !row.AgentOnly || ref.Incarnation != 1:
	case caller.SidecarId == row.SidecarId && ref == row.ref() && row.BirthKey != ([sha256.Size]byte{}):
		kind = enclaveAgentReportBorn
	case caller.SidecarId == row.SidecarId && ref.EnclaveId == row.SuccessorEnclaveId:
		kind = enclaveAgentReportSuccessor
	case caller.SidecarId != row.SidecarId && ref == row.ref() && row.PredecessorEnclaveId != (sidecar.Id{}):
		// the replaced incarnation, not removed yet, reports its successor again: its sponsor alone matches the room
		kind = enclaveAgentReportSuccessor
	}
	if kind == enclaveAgentReportNone {
		return kind, nil
	}
	agentOnly, err := self.networks.AgentOnly(ctx, ref.NetworkId)
	if err != nil || !agentOnly {
		return enclaveAgentReportNone, err
	}
	return kind, nil
}

// See enclaveAgentReports.
func (self *McpEnclaveBroker) replaced(ctx context.Context, ref EnclaveIncarnation) error {
	_, err := self.Replaced(ctx, ref.NetworkId, ref.EnclaveId)
	return err
}

// The recheck of an agent-only network's own launch (EnclaveLaunchRequest.recheck): every gate again, and the network's
// row still naming exactly this launch.
func (self *McpEnclaveBroker) agentRecheck(networkId sidecar.Id, named func(ctx context.Context, row *McpEnclaveRow) bool) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := self.agentOnly(ctx, networkId); err != nil {
			return err
		}
		row, err := self.store.Read(ctx, networkId)
		if err != nil {
			return err
		}
		if !row.AgentOnly {
			return ErrMcpEnclaveNotAgentOnly
		}
		if !named(ctx, row) {
			return ErrMcpEnclaveExists
		}
		return ctx.Err()
	}
}

// A create's gates, in an agent-only network.
func (self *McpEnclaveBroker) agentOnly(ctx context.Context, networkId sidecar.Id) error {
	if err := self.admit(ctx, networkId, ComputeProviderIdCathedral); err != nil {
		return err
	}
	agentOnly, err := self.networks.AgentOnly(ctx, networkId)
	if err != nil {
		return err
	}
	if !agentOnly {
		return ErrMcpEnclaveNotAgentOnly
	}
	return nil
}

// Whether caller is the incarnation row names, and it runs. A sidecar no enclave ran as, or one whose room ended, is
// not. Nor is any for a later incarnation than the enclave's first: the row names that one by its sponsor (follow), a
// device whose own launch needs a signature.
func (self *McpEnclaveBroker) isRunning(ctx context.Context, row *McpEnclaveRow, sidecarId sidecar.Id) (bool, error) {
	if row.SidecarId != sidecarId || row.Incarnation != 1 {
		return false, nil
	}
	record, err := self.launcher.Read(ctx, row.ref())
	if errors.Is(err, ErrEnclaveNotFound) {
		return false, nil
	}
	return err == nil && record.State == enclaveRunning && !record.VmGone, err
}

// SHA-256 of the running incarnation's call for its successor: the network, the incarnation and its sidecar, and the
// successor's enclave and sidecar. B and the launch's terms join it in the effect key (mcpEnclaveBirthAuthorization).
func mcpEnclaveSuccessorKey(running *McpEnclaveRow, successorEnclaveId sidecar.Id, successorSidecarId sidecar.Id) [sha256.Size]byte {
	return sha256.Sum256(bytes.Join([][]byte{[]byte("urnetwork-mcp-enclave-successor"), running.NetworkId.Bytes(), running.EnclaveId.Bytes(),
		binary.BigEndian.AppendUint64(nil, running.Incarnation), running.SidecarId.Bytes(), successorEnclaveId.Bytes(), successorSidecarId.Bytes()}, nil))
}

// Launches a make-before-break successor in an agent-only network (§51.6, D-AG-5): another enclave of the network, for
// caller, the authenticated running incarnation, whose call for exactly launch's bytes and terms is its authorization.
// launch shows no approval of its own, and its B names caller as the sponsor; successorSidecarId is the sidecar the
// successor joins as. Its creation counts nothing. While another successor starts or runs it answers
// ErrMcpEnclaveExists; one whose launch was refused, or that ended, is removed for this one.
func (self *McpEnclaveBroker) Successor(ctx context.Context, caller *ComputeCaller, launch *EnclaveLaunchRequest, successorSidecarId sidecar.Id) (*EnclaveRecord, error) {
	if caller == nil || caller.SidecarId == (sidecar.Id{}) || caller.MemberId == (sidecar.Id{}) || caller.Tagged() || caller.ReadOnly ||
		caller.Ephemeral || caller.DelegationAdmitted || launch == nil || launch.Spec == nil || launch.NetworkId != caller.NetworkId ||
		launch.SidecarId != caller.SidecarId || launch.Spec.Incarnation != 1 || launch.Role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS ||
		launch.Authorization != nil || len(launch.ApprovedAction) != 0 || launch.Kept ||
		successorSidecarId == (sidecar.Id{}) || successorSidecarId == caller.SidecarId {
		return nil, ErrMcpEnclaveInvalid
	}
	networkId := caller.NetworkId
	row, err := self.store.Read(ctx, networkId)
	if err != nil {
		return nil, err
	}
	if !row.AgentOnly {
		return nil, ErrMcpEnclaveNotAgentOnly
	}
	if err := self.agentOnly(ctx, networkId); err != nil {
		return nil, err
	}
	running, err := self.isRunning(ctx, row, caller.SidecarId)
	if err != nil {
		return nil, err
	}
	if !running || row.EnclaveId == launch.Spec.EnclaveId {
		return nil, ErrMcpEnclaveInvalid
	}
	if row, err = self.removePredecessor(ctx, row); err != nil {
		return nil, err
	}
	ended := row.SuccessorEnclaveId
	if ended != (sidecar.Id{}) && ended != launch.Spec.EnclaveId {
		ref := EnclaveIncarnation{NetworkId: networkId, EnclaveId: ended, Incarnation: 1}
		record, err := self.newest(ctx, ref)
		if err != nil && !errors.Is(err, ErrEnclaveNotFound) {
			return nil, err
		}
		if record != nil && record.State <= enclaveRunning {
			return nil, ErrMcpEnclaveExists
		}
		if err := self.remove(ctx, ref); err != nil {
			return nil, err
		}
	}
	row, err = self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
		if !row.AgentOnly {
			return ErrMcpEnclaveNotAgentOnly
		}
		if row.EnclaveId == launch.Spec.EnclaveId || row.SidecarId != caller.SidecarId {
			return ErrMcpEnclaveInvalid
		}
		if row.PredecessorEnclaveId != (sidecar.Id{}) || row.SuccessorEnclaveId != ended && row.SuccessorEnclaveId != launch.Spec.EnclaveId {
			// another replacement came first
			return ErrMcpEnclaveExists
		}
		row.SuccessorEnclaveId, row.SuccessorSidecarId = launch.Spec.EnclaveId, successorSidecarId
		return nil
	})
	if err != nil {
		return nil, err
	}
	request, err := self.successorRequest(row, launch)
	if err != nil {
		return nil, err
	}
	record, err := self.launcher.Create(ctx, request)
	if err != nil {
		return record, err
	}
	if _, err := self.launched(ctx, record.Ref); err != nil {
		return nil, err
	}
	return record, nil
}

// launch as the successor row names, under the exact effect the running incarnation's call asks for.
func (self *McpEnclaveBroker) successorRequest(row *McpEnclaveRow, launch *EnclaveLaunchRequest) (*EnclaveLaunchRequest, error) {
	ref := EnclaveIncarnation{NetworkId: row.NetworkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: launch.Spec.Incarnation}
	action, err := mcpEnclaveCallAction(ref, ComputeProviderIdCathedral, launch.Shape, launch.PricePerHourNanoUsd, launch.Egress)
	if err != nil {
		return nil, err
	}
	running := *row
	request := *launch
	request.birthKey = mcpEnclaveSuccessorKey(row, row.SuccessorEnclaveId, row.SuccessorSidecarId)
	request.Authorization = mcpEnclaveBirthAuthorization(row.NetworkId, request.birthKey, launch.Spec.Bootstrap, action)
	request.ApprovedAction = action
	request.recheck = self.agentRecheck(row.NetworkId, func(ctx context.Context, current *McpEnclaveRow) bool {
		stands, err := self.isRunning(ctx, current, running.SidecarId)
		return err == nil && stands && current.ref() == running.ref() && current.SuccessorEnclaveId == running.SuccessorEnclaveId &&
			current.SuccessorSidecarId == running.SuccessorSidecarId
	})
	return &request, nil
}
