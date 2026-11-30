//go:build !ios_extension && !sidecar_http

// The limited_use mark (DESIGN-COMPUTE §25.10's Where the data goes; D-CONN-10, IC-20, D-MCP-16; Q-CONN-9 as QD-1273
// answers it; CONN-M13-07): the API every other part checks.
//
//	mark     a read under a definition whose model rule is limited_use (Google's), a service_call read (CONN-M13-08)
//	         or a Google calendar's calendar_list (MAILCAL-M13-12), gives the run RunMarkLimitedUse for good
//	         (MarkServiceRead), which, like taint, it never loses: set in memory first, then fsynced into the run's
//	         file before the data that gives it leaves the daemon (RunStore.Mark, DESIGN §16.6's write-ahead), every
//	         rewrite keeping it. A read under an any definition gives none; one whose rule this build does not know
//	         gives it, failing closed
//	read     Sidecar.RunMarks answers a run's marks, the InferMarkSource's RunMarks shape: what INFER's router checks
//	         before the route and before a join or replay (service_model, §6.4), what GW's run handle unions over a
//	         process's runs (§8.9), what SKILL's and HARN's agent_launch, agent_send and agent_prompt read, and what
//	         CTXH's session entries carry as marks bit 0 (HarnessMarkLimitedUse). A run whose file is missing or
//	         unreadable answers ErrRunMarksUnread, which every reader takes as every mark, and RunMarksLimitedUse
//	         reads it marked, as Tainted reads it tainted
//	shared   a harness process's runs share it as they share taint (§8.9): GW's union reads every run of a handle's
//	         process and of those above it, and MCP marks every run its session's taint reaches (McpCall.Mark)
//	pushes   every push a marked run makes carries limited_use in its sealed provenance beside the tainted bit
//	         (EvsWritePathsArgs.LimitedUse, EvsProvenance.limited_use, field 6; Appendix D's §11.6 row), sealed, so no
//	         metadata row, and outside the agent signature's bytes; a reader that takes such a version into its run
//	         takes the mark as it takes taint (EvsPushProvenance.MarksLimitedUse)
//	mcp      an external harness's own model has no router in its path, so the daemon serves a limited_use service's
//	         results, and anything carrying the mark, an evs_read of a marked version among them, only to a session
//	         whose harness process holds a run handle at the gateway (Sidecar.GatewayRunHandleHeld,
//	         McpResult.MarkLimitedUse): any other session gets service_model
//
// The router's refusal, the gateway's union, the propagation into children, messages, continuations and forks, and the
// session entries' bit are their areas' code on this API.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// What MarkServiceRead marks a run in: the network's run store (Sidecar.Runs), a Harness run's store, or a test's.
type RunMarker interface {
	// RunStore.Mark: the mark in memory, then fsynced into the run's file before it answers.
	Mark(ctx context.Context, runId Id, mark string) error
}

// Gives runId the limited_use mark before a read under definition returns its data (§25.10's mark), write-ahead: an
// error means the file may not say so, and the caller fails the read, so the data never leaves. A definition whose
// model rule is any marks nothing; one whose rule this build does not know marks, failing closed. A read bound to no
// run, or with no definition, is refused: whoever reads a service's data reads it in a run.
func MarkServiceRead(ctx context.Context, runs RunMarker, runId Id, definition *ServiceDefinition) error {
	if definition == nil {
		return errors.New("a service read's mark needs its definition")
	}
	if definition.ModelRule == ServiceModelAny {
		return nil
	}
	if runs == nil || runId == (Id{}) {
		return fmt.Errorf("a limited_use service's read needs a run to mark: %w", ErrRunUnknown)
	}
	return runs.Mark(ctx, runId, RunMarkLimitedUse)
}

// Whether marks, as a run's store answered them with err, carry limited_use: where they name it, where they name a
// mark this build does not know (HarnessMarkOf, which reads such a name as every mark), and where they do not read, so
// a caller that cannot tell fails closed.
func RunMarksLimitedUse(marks []string, err error) bool {
	return err != nil || HarnessMarkOf(marks)&HarnessMarkLimitedUse != 0
}

// The marks of runId, as the network's run store holds them (§25.10, §7.8; see RunStore.Marks): ErrRunMarksUnread,
// which a reader takes as every mark, where the store cannot answer, before enrollment and while Locked among the
// reasons, or where the run's file is missing or unreadable. The shape of InferMarkSource's RunMarks.
func (self *Sidecar) RunMarks(ctx context.Context, runId Id) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRunMarksUnread, err)
	}
	runs, err := self.Runs()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRunMarksUnread, err)
	}
	return runs.Marks(runId)
}

// Whether runId carries limited_use, failing closed (RunMarksLimitedUse): what a write bound to the run seals as its
// push's bit (EvsWritePathsArgs.LimitedUse).
func (self *Sidecar) RunLimitedUse(runId Id) bool {
	marks, err := self.RunMarks(context.Background(), runId)
	return RunMarksLimitedUse(marks, err)
}

// Whether the Harness run carries limited_use, failing closed: its marks name it, name a mark this build does not know,
// or do not read, HarnessRun.Marks then answering every mark. What its writes seal as their push's bit.
func (self *HarnessRun) LimitedUse() bool {
	marks, err := self.Marks()
	return err != nil || marks&HarnessMarkLimitedUse != 0
}
