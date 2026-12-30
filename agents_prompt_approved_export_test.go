//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"testing"
)

// What the record answers where the person gave no yes that starts a turn.
var ErrAgentPromptUnapprovedForTest = errAgentPromptUnapproved

// AgentPromptApprovedForTest is what record's device finds of the person's yes to message, for its agent whose card has
// agentId, with P as states has it.
func AgentPromptApprovedForTest(ctx context.Context, t *testing.T, record *SidecarRecord, message *AgentMessageRead, agentId Id, states func() (ApprovalStates, error)) error {
	t.Helper()
	held, err := states()
	if err != nil {
		t.Fatal(err)
	}
	return record.Approvals().promptApproved(ctx, message, agentId, held)
}
