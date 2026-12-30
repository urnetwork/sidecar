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
// A person's no to what they pressed themselves ends that request and no more (owner decision 1482): their next press files a
// new one, which needs a yes of its own (ApprovalGate.candidate). The same mark says whose press it is, for acts of every
// kind, and WithPersonWaits which requests it waited on, so that a page or command that asks again hears the no.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
)

// The key under which a call's context names the kinds of act that the person's call starts.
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

// to with what from says of the press, for work that outlives the call that began it.
func carryPersonStart(from context.Context, to context.Context) context.Context {
	return context.WithValue(context.WithValue(to, personStartKey{}, from.Value(personStartKey{})), personWaitsKey{}, from.Value(personWaitsKey{}))
}

// The key under which a call's context says that the person waits for the act.
type personWaitsKey struct{}

// ctx of a press that has waited on the requests approvalIds since the person pressed, and on none as they press. A no to
// one of those answers it, and a no to another request doesn't. A press whose ctx doesn't say hears an earlier no once.
// What it says lets nothing through: at most a request is filed that needs a yes.
func WithPersonWaits(ctx context.Context, approvalIds ...Id) context.Context {
	return context.WithValue(ctx, personWaitsKey{}, append([]Id{}, approvalIds...))
}

// What WithPersonWaits said of ctx's press, nil where nothing did.
func personWaits(ctx context.Context) []Id {
	approvalIds, _ := ctx.Value(personWaitsKey{}).([]Id)
	return approvalIds
}

// Whether action is the person's own press, outside every run and with nothing in it that an agent or a page's text chose:
// what an earlier no doesn't hold back.
func personPresses(ctx context.Context, action *SidecarAction, tainted bool) bool {
	return !tainted && action.RunId == nil && action.AgentId == nil && action.earlier == nil && personStarts(ctx, action)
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
