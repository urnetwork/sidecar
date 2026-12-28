//go:build !ios_extension

// Which approvals stand after the act they were given for, and are listed where the person sees them on every device, with
// a way to take each back there (owner decision 1277). A key that is held on the computer an agent runs on approves
// nothing that lasts but these (record_approval_key.go): the person's yes was given beside the agent, so they must be able
// to find it later, from another device too, and end it.
//
// Closed by default: an action that nobody judged, and a kind whose list or whose end isn't there, answer false.
//
// Pure, safe for concurrent use.

package sidecar

import "github.com/urnetwork/sidecar/protocol"

// What a standing approval lets happen.
type StandingApprovalKind string

const (
	// A program's shared link, which its page lists and withdraws.
	StandingApprovalProgramShare StandingApprovalKind = "program_share"
	// A program's schedule, which its page lists and ends.
	StandingApprovalProgramSchedule StandingApprovalKind = "program_schedule"
	// A git repository on the person's list for their agents, or let onto their cloud computers, which the list shows and
	// removes.
	StandingApprovalRepository StandingApprovalKind = "repository"
	// An assistant outside URnetwork that reads through one computer of the person's until its end (assistant_use.go).
	StandingApprovalAssistant StandingApprovalKind = "assistant"
)

// The kind under which a yes to action is listed and taken back, false for every action that is over once it ran, that ends
// with its session or run, or that no list shows.
func StandingApprovalKindOf(action *protocol.CanonicalAction) (StandingApprovalKind, bool) {
	if action == nil || action.GetScope() {
		return "", false
	}
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionProgramShare:
		return StandingApprovalProgramShare, true
	case SidecarActionProgramSchedule:
		return StandingApprovalProgramSchedule, true
	case SidecarActionGitRepositoryUse:
		if use, err := parseGitRepositoryUse(action.GetDeviceAction()); err == nil && !use.Reason.session() {
			return StandingApprovalRepository, true
		}
	case SidecarActionAssistantUse:
		return StandingApprovalAssistant, true
	}
	return "", false
}
