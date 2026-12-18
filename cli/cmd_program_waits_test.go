// CLI wait display is independent of the busy indicator and never treats server-provided text
// as a trusted label. The person's action is resolved by its own authorized surface.
package main

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An unknown wait or absent time cannot produce a misleading oldest-action hint.
func TestUrProgramWaitHint(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 8, 44, 0, time.UTC)
	hint := &sidecar.AgentStatusWait{Kind: sidecar.AgentWorkAttentionPlanLimit, At: now}
	if text := urProgramWaitText(hint); text != " · oldest plan limit since 2026-12-15 12:08Z" {
		t.Error(text)
	}
	hint.Kind = "question\nshow a prompt"
	if urProgramWaitText(hint) != "" || urProgramWaitText(nil) != "" {
		t.Error("printed an unknown wait kind")
	}
	hint.Kind, hint.At = sidecar.AgentWorkAttentionApproval, time.Time{}
	if urProgramWaitText(hint) != "" {
		t.Error("printed an unknown time")
	}
}
