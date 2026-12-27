//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A verified management channel targets an existing native agent by id.
// The destination derives the author of each instruction from the
// authenticated caller. No command can override that origin.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// Only an actual carried person's SSH channel can control an agent. A
// read-only grant in a roster, a run or a test transport is insufficient.
func sshAgentManagement(link HarnessAttachLink) bool {
	d, ok := link.(*sshDeviceLink)
	if !ok || d == nil || d.launchOnly || d.hostsOnly || d.joinOnly != (Id{}) || d.grant == nil || d.grant.local == nil {
		return false
	}
	h := d.Header()
	return h.SidecarId == d.grant.source.Id && h.Mode == HarnessAttachModeCarried && h.Origin != nil &&
		h.Origin.Kind == HarnessOriginPerson && harnessOriginCheck(h.Origin) == nil
}

// Ordinary devices and measured enclaves never share a continuation domain.
const harnessDeviceContinuePrefix = "ur:continue-device:1:"

// Require a signed person grant to an ordinary device. A requested
// cross-member grant or a command channel can never satisfy this check.
func harnessDeviceManagement(link HarnessAttachLink) bool {
	d, ok := link.(*sshDeviceLink)
	return ok && harnessSponsorPerson(d) && d.grant.enclave == nil && d.grant.login == "" && d.grant.requested == nil
}

// Require a person's own grant to a computer of theirs for its public names: a device, or their agents' enclave, whose
// daemon names its container's ports alone (tls_publish_container.go).
func harnessNamesManagement(link HarnessAttachLink) bool {
	d, ok := link.(*sshDeviceLink)
	return ok && harnessSponsorPerson(d) && d.grant.login == "" && d.grant.requested == nil
}

// Preserve only the opaque id and the activity state to list or wait on
// another member's agent, and what its device tells this caller of their own
// work. Even sorting by a private name could reveal it.
func harnessRequestedAgent(row HarnessManageAgent) HarnessManageAgent {
	return HarnessManageAgent{Id: row.Id, Status: row.Status, Guest: row.Guest}
}

// Neither the agent's model, its program nor its session or name is
// needed to address it. Nothing in a model's reply travels this path.
func harnessRequestedList(list *HarnessManageListReply) {
	for i, row := range list.Agents {
		list.Agents[i] = harnessRequestedAgent(row)
	}
	slices.SortFunc(list.Agents, func(a, b HarnessManageAgent) int { return a.Id.Cmp(b.Id) })
}

// Reject extra arguments, alternate identifiers, incomplete instructions
// and owner-only operations before looking up an agent.
func harnessManageCommand(cmd *HarnessRpcCommand, requested bool) (Id, bool) {
	id, err := ParseId(cmd.Agent())
	if err != nil || id == (Id{}) || id.String() != cmd.Agent() {
		return Id{}, false
	}
	switch cmd.Type {
	case HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp:
		var text string
		if _, _, paired := harnessPairedText(cmd); paired && !requested && cmd.Decode("message", &text) && text != "" {
			// signed for the link itself: only one with a paired device takes it
			return id, true
		}
		if requested && cmd.Type == HarnessRpcFollowUp || len(cmd.fields) != 5 || !cmd.Decode("message", &text) || text == "" {
			return Id{}, false
		}
		if _, _, _, ok := harnessManagementReference(cmd); !ok {
			return Id{}, false
		}
	case HarnessRpcAbort, HarnessRpcGetState, HarnessRpcGetMessages:
		if requested && cmd.Type == HarnessRpcGetMessages {
			return Id{}, false
		}
		if len(cmd.fields) != 1 {
			return Id{}, false
		}
	case HarnessRpcDeadline, HarnessRpcQuestions, HarnessRpcThread:
		// the run's own person alone, never another member's device
		if requested || len(cmd.fields) != 2 || cmd.Field("params") == nil {
			return Id{}, false
		}
	default:
		return Id{}, false
	}
	return id, true
}

// Address an open agent on a management link. Submit once and never
// replay a mutation on a reconnected channel.
func (self *HarnessRemoteSession) ManageAgent(ctx context.Context, id Id, operation, text string) (*HarnessManageAgent, error) {
	return self.manageAgent(ctx, id, operation, text, nil)
}

// Resolve the current address only on the same verified caller channel.
func (self *HarnessRemoteSession) manageAgent(ctx context.Context, id Id, operation, text string, explicit *harnessManagementAddress) (*HarnessManageAgent, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !sshAgentManagement(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), operation)
	if cmd.SetField("agent", id.String()) != nil || text != "" && cmd.SetField("message", text) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.callAddressed(ctx, cmd, operation, explicit)
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Success {
		return nil, ErrHarnessRpcRefused
	}
	if operation != HarnessRpcGetState {
		return nil, nil
	}
	var row HarnessManageAgent
	if json.Unmarshal(response.Data, &row) != nil || row.Id != id {
		return nil, ErrHarnessRpcRefused
	}
	if sshRequestedManagement(self.codec.link) {
		row = harnessRequestedAgent(row)
	}
	return &row, nil
}
