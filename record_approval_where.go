//go:build !ios_extension

// Where an approval counts (§16.6, DESIGN-COMPUTE.md §7.11, DESIGN-UI.md CN6). A policy may count a decision on another
// of the member's devices and none on the one that asked, or the reverse. The spend check refuses a decision on a
// channel the governing list leaves out, and an approver's first decision is the one kept, so one signed on the wrong
// channel would also stand in the way of the right one. The approver side therefore signs none, and a waiting request
// says where to answer it.
package sidecar

import (
	"context"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The rule that governs the action counts no approval on this device's channel. A denial counts on any.
var ErrApprovalUncounted = fmt.Errorf("%w: the network's rules count no approval of this from this device", ErrSidecarApprovalNotEligible)

// The names of the network's devices, as the config head this device holds gives them.
type ApprovalDeviceNames interface {
	ApprovalDeviceNames(ctx context.Context) (map[Id]string, error)
}

// The member's approval-capable devices at P, which a state may answer beside SpendState.
type approvalDevices interface {
	approvalDevices(memberId Id) []Id
}

var _ approvalDevices = (*ConfigApprovalStates)(nil)

// In id order.
func (self *ConfigApprovalStates) approvalDevices(memberId Id) []Id {
	devices := []Id{}
	for sidecarId := range self.config.sidecars {
		if self.ApprovalCapable(sidecarId, memberId) {
			devices = append(devices, sidecarId)
		}
	}
	slices.SortFunc(devices, Id.Cmp)
	return devices
}

// The channels the rule that governs request now counts, and the state it is read at. False where this device reads no
// such rule, and the requester's own spend check alone decides.
func (self *ApprovalApprover) governingEvidence(request *StoredApprovalRequest) (SpendState, []protocol.ApprovalChannel, bool) {
	state, err := self.sidecar.approvalSpendState()
	if err != nil || state == nil || state.Forked() {
		return nil, nil, false
	}
	rule, err := state.Govern(request.Action, recordIdOf(request.Request.GetRequesterSidecarId()), self.sidecar.clock.Now())
	if err != nil {
		return nil, nil, false
	}
	return state, rule.Evidence(), true
}

// Whether a governing list of evidence counts an approval on channel. The rows of a policy that names no list hold the
// format's three, which take this computer's unlock with them (approvalUnlockListed); where the document itself names
// those three, no request is on the unlock's channel (ApprovalApprover.channel).
func approvalCounts(evidence []protocol.ApprovalChannel, channel protocol.ApprovalChannel) bool {
	if channel == ApprovalChannelUnlock {
		return approvalUnlockListed(evidence)
	}
	return slices.Contains(evidence, channel)
}

// ErrApprovalUncounted where the rule that governs request counts no approval on channel.
func (self *ApprovalApprover) checkCounted(request *StoredApprovalRequest, channel protocol.ApprovalChannel) error {
	if _, evidence, ok := self.governingEvidence(request); ok && !approvalCounts(evidence, channel) {
		return fmt.Errorf("%w: it takes %s", ErrApprovalUncounted, approvalChannelNames(evidence))
	}
	return nil
}

// The channels' names, for a person.
func approvalChannelNames(channels []protocol.ApprovalChannel) string {
	names := ""
	for _, channel := range channels {
		if name := approvalChannelName(channel); name != "" {
			if names != "" {
				names += ", "
			}
			names += name
		}
	}
	return names
}

// Fills in item's Uncounted, which leaves a denial alone to give here, and in Elsewhere the member's other devices whose approval the rule counts, each by its
// name or, for one the config names nowhere, its id.
func (self *ApprovalApprover) readWhere(ctx context.Context, item *SidecarRequestItem, request *StoredApprovalRequest, here Id, memberId Id) {
	if item.Channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED {
		return
	}
	state, evidence, ok := self.governingEvidence(request)
	if !ok {
		return
	}
	if item.Uncounted = !approvalCounts(evidence, item.Channel); item.Uncounted {
		item.Decisions = slices.DeleteFunc(item.Decisions, func(decision string) bool { return decision == SidecarDecisionApprove })
	}
	if approvalFilesNamed(request) != nil {
		// a message's files are on the device that asks alone, so no other one approves it
		return
	}
	member, ok := state.(approvalDevices)
	if !ok {
		return
	}
	names := map[Id]string{}
	if self.deviceNames != nil {
		if read, err := self.deviceNames.ApprovalDeviceNames(ctx); err == nil {
			names = read
		}
	}
	requester := recordIdOf(request.Request.GetRequesterSidecarId())
	for _, deviceId := range member.approvalDevices(memberId) {
		channel := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
		if deviceId == requester {
			channel = protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
		}
		if deviceId == here || !slices.Contains(evidence, channel) {
			continue
		}
		name := names[deviceId]
		if name == "" {
			name = deviceId.String()
		}
		item.Elsewhere = append(item.Elsewhere, name)
	}
	slices.Sort(item.Elsewhere)
}
