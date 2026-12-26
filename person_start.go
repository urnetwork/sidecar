//go:build !ios_extension

// Whether the person started an act that lasts themselves (owner decision 1472). The computer's own unlock approves such an
// act (approval_unlock.go) only where it is known here that they did:
//
//	mark    a call's context names the kinds of act that the person's call starts. Only this process sets it: the daemon
//	        for a method of its table and a caller that no agent's program is above (person_start_daemon.go), an app for a
//	        page's own button (WithPersonStart), and a run for the person's own answer in it (withPersonStartInRun).
//	        Nothing a caller sends sets it, and no mark reads as no
//	kept    beside the request in this computer's own ledger, at the moment the request is filed (ApprovalRequestRow). The
//	        request itself doesn't say it, so no other device or server takes a request's word for it
//	joined  never: a person's start doesn't join a request that waits without the mark, and nothing gives one the mark later
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
)

type personStartKey struct{}

// One call's mark: the kinds the person's call starts, and the run it answers in, the zero Id for none.
type personStart struct {
	kinds []SidecarActionKind
	runId Id
}

// ctx for an act of one of kinds that the person starts by the call at hand, outside every run. For the process that shows
// the person the button alone.
func WithPersonStart(ctx context.Context, kinds ...SidecarActionKind) context.Context {
	return context.WithValue(ctx, personStartKey{}, &personStart{kinds: slices.Clone(kinds)})
}

// WithPersonStart for what the person chose in the run runId itself: a higher limit for the agent that stopped, the
// address that their own Go app asked for.
func withPersonStartInRun(ctx context.Context, runId Id, kind SidecarActionKind) context.Context {
	return context.WithValue(ctx, personStartKey{}, &personStart{kinds: []SidecarActionKind{kind}, runId: runId})
}

// to with from's mark, for work that outlives the call that began it.
func carryPersonStart(from context.Context, to context.Context) context.Context {
	return context.WithValue(to, personStartKey{}, from.Value(personStartKey{}))
}

// Whether ctx's call is one by which the person starts acts of kind, outside every run.
func personStartsKind(ctx context.Context, kind SidecarActionKind) bool {
	start, _ := ctx.Value(personStartKey{}).(*personStart)
	return start != nil && start.runId == (Id{}) && slices.Contains(start.kinds, kind) && !SidecarProgramCalls(ctx)
}

// Whether the person started action, by the mark that ctx carries. An action of a run counts only under a mark for that
// run, and a program that acts as itself starts nothing.
func personStarts(ctx context.Context, action *SidecarAction) bool {
	start, _ := ctx.Value(personStartKey{}).(*personStart)
	if start == nil || !slices.Contains(start.kinds, action.Kind) {
		return false
	}
	if start.runId != (Id{}) {
		return action.RunId != nil && *action.RunId == start.runId
	}
	return action.RunId == nil && action.AgentId == nil && !SidecarProgramCalls(ctx)
}
