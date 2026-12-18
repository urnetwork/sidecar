//go:build !ios_extension

// A reason for a clean scheduled request on kinds whose version 5
// representation always carries field 48. It never marks a run tainted
// or grants permission to proceed (QD-1985).
package sidecar

import "github.com/urnetwork/sidecar/protocol"

// The sole explanatory value on a request outside the approved scope.
const approvalScheduledScopeReason = "scheduled_scope"

// Only these three kinds require field 48 even for a clean request.
// Actual taint retains its usual explanation.
func approvalScheduledScope(action *protocol.CanonicalAction) bool {
	reasons := action.GetTaintReasons()
	if len(reasons) != 1 || reasons[0] != approvalScheduledScopeReason {
		return false
	}
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionFetchUnlistedUrl, SidecarActionTaintedSend, SidecarActionServiceWrite:
		return true
	}
	return false
}
