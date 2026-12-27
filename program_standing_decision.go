//go:build !ios_extension && !sidecar_http

// Local evidence for an action under a program's standing approval.
// A proposal, a tool name and a clean run by themselves authorize nothing.
// Re-read the committed schedule, approved manifest and root before use.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Fail closed on every unsupported action. An approved tool cannot turn
// an unrelated operation into a covered one or extend its own scope.
func programStandingActionCovered(scope *ProgramStandingApproval, tool string, action *protocol.CanonicalAction, tainted bool) bool {
	if tainted || scope == nil || action == nil || action.GetScope() || len(action.GetTaintReasons()) != 0 ||
		!scope.CoversTool(tool) || action.GetAuto().GetBasis() == approvalComputeAutoBasisTaint {
		return false
	}
	kind := SidecarActionKind(action.GetKind())
	rules := action.GetAuto().GetRules()
	// An invitation on this approved calendar is covered by §29.10.
	// Any other reason for a review stays with the person, even if the
	// invitation would otherwise match.
	if kind == SidecarActionCalendarWrite {
		if action.GetAuto().GetBasis() != approvalComputeAutoBasisAlways || len(rules) != 1 || rules[0] != uint32(SafetyRuleReachesPeople) {
			return false
		}
	} else if len(rules) != 0 {
		return false
	}
	switch kind {
	case SidecarActionMail:
		if tool != "mail_send" || len(action.GetRecipients()) == 0 {
			return false
		}
		for _, address := range action.GetRecipients() {
			if !scope.CoversMailRecipient(address) {
				return false
			}
		}
		return true
	case SidecarActionFetchUnlistedUrl:
		return tool == WebFetchToolName && action.GetHost() != "" && scope.CoversFetchHost(action.GetHost())
	case SidecarActionServiceWrite:
		call := action.GetServiceCall()
		return tool == ServiceToolCall && call.GetClass() == approvalComputeServiceClassWrite && scope.CoversConnection(call.GetLabel(), call.GetMethod())
	case SidecarActionCalendarWrite:
		events := action.GetCalendarEvents()
		if len(events) == 0 || len(action.GetCalendarTarget()) != sha256.Size || len(action.GetCalendarLink()) != len(Id{}) ||
			!scope.CoversCalendar(recordIdOf(action.GetCalendarLink()), [sha256.Size]byte(action.GetCalendarTarget())) {
			return false
		}
		reachesPeople := false
		for _, event := range events {
			if len(event.GetAttendees()) != 0 || len(event.GetBefore().GetAttendees()) != 0 || len(event.GetMails()) != 0 {
				reachesPeople = true
			}
			switch event.GetOperation() {
			case approvalComputeEventOperationAdd:
				if tool != CalendarToolAdd {
					return false
				}
			case approvalComputeEventOperationChange:
				if tool != CalendarToolUpdate {
					return false
				}
			case approvalComputeEventOperationRemove:
				if tool != CalendarToolDelete {
					return false
				}
			default:
				return false
			}
		}
		return reachesPeople
	}
	return false
}

// A sync can leave session bodies deferred. Open just the observed entries of the
// selected local runs, never blobs or another writer's journal. Loading an entry
// can change the revision. Read the catalog anew before testing its signed history.
func (self *programScheduleView) openScheduledRuns(ctx context.Context, runs map[Id]Id) (*programScheduleView, error) {
	if err := self.store.checkReadVault(ctx, self.vaultId); err != nil {
		return nil, err
	}
	runner := self.record.writer.sidecarId
	count, err := self.record.Reader().FetchBodies(ctx, self.vaultId, func(entry *RecordReadEntry) bool {
		if !programScheduleHasHeader(entry) || entry.Kind() != RecordKindSessionEntry {
			return false
		}
		header := entry.Header.Header
		if len(header.GetRunId()) != len(Id{}) || !bytes.Equal(header.GetWriterSidecarId(), runner[:]) ||
			RecordSource(header.GetSource()) != RecordSourceObserved {
			return false
		}
		run := recordIdOf(header.GetRunId())
		agent, ok := runs[run]
		return ok && run != (Id{}) && agent != (Id{}) && bytes.Equal(header.GetAgentId(), agent[:])
	})
	if err != nil {
		return nil, err
	}
	if err := self.store.checkReadVault(ctx, self.vaultId); err != nil {
		return nil, err
	}
	if count == 0 {
		return self, nil
	}
	next, err := readProgramScheduleView(ctx, self.record, self.store)
	if err != nil {
		return nil, err
	}
	if next.vaultId != self.vaultId {
		return nil, ErrProgramScheduleRefused
	}
	return next, nil
}

// The local run and agent have exactly one signed, observed session root
// naming this program and schedule. A missing or unreadable root is not
// evidence, even if a current program with the same name is visible.
// A root this writer signed that the store did not take yet, as one that is
// read-only until it is paid for does not, is read from the writer's journal.
// Another entry since the schedules were read says nothing about the root,
// so it is told apart (errProgramScheduleMoved): the caller reads both anew.
func (self *programScheduleView) scheduledRoot(ctx context.Context, run, agent, program, schedule Id) error {
	proved, moved := false, false
	err := self.record.Reader().viewSynced(ctx, self.vaultId, nil, func(log *recordReadLog) {
		if log == nil {
			return
		}
		// a view is taken of a whole log only, so one with entries unread is one that a later sync has begun to read
		if moved = !log.complete || log.searchRevision != self.catalog.revision; moved {
			return
		}
		found := false
		// One entry of the run: its only one with no parent is the root, and no other names a program.
		take := func(body *protocol.SessionEntryBody) bool {
			if len(body.GetParentNodeId()) != 0 {
				return len(body.GetProgramId()) == 0 && len(body.GetScheduleId()) == 0
			}
			if found || !bytes.Equal(body.GetProgramId(), program[:]) || !bytes.Equal(body.GetScheduleId(), schedule[:]) {
				return false
			}
			found = true
			return true
		}
		for _, entry := range log.ordered {
			if !programScheduleHasHeader(entry) {
				return
			}
			if entry.Kind() != RecordKindSessionEntry {
				continue
			}
			header := entry.Header.Header
			if !bytes.Equal(header.GetRunId(), run[:]) {
				continue
			}
			if entry.State != RecordEntryLive || entry.BodyInvalid || RecordSource(header.GetSource()) != RecordSourceObserved ||
				!bytes.Equal(header.GetWriterSidecarId(), self.record.writer.sidecarId[:]) || !bytes.Equal(header.GetAgentId(), agent[:]) {
				return
			}
			body := &protocol.SessionEntryBody{}
			if proto.Unmarshal(entry.Body, body) != nil || !take(body) {
				return
			}
		}
		for _, session := range self.catalog.sessions {
			if !bytes.Equal(session.header.GetRunId(), run[:]) {
				continue
			}
			if session.body == nil || RecordSource(session.header.GetSource()) != RecordSourceObserved ||
				!bytes.Equal(session.header.GetAgentId(), agent[:]) || !take(session.body) {
				return
			}
		}
		proved = found
	})
	if err != nil {
		return err
	}
	if moved {
		return errProgramScheduleMoved
	}
	if !proved {
		return ErrProgramStandingHistoryUnproved
	}
	return self.store.checkReadVault(ctx, self.vaultId)
}

// Require a current claim and its linked authorization, the exact runner,
// current narrowed scope, matching budget ceilings and an untainted tool
// invocation. A refusal leaves the action for the person's ordinary gate.
func (self *Sidecar) programStandingEvidence(ctx context.Context, action *SidecarAction) (*programStandingDecision, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.run == nil || call.run.schedule == nil || action == nil || action.RunId == nil || action.AgentId == nil ||
		*action.RunId != call.run.Id() || *action.AgentId != call.run.AgentId() || action.Uses > 1 || len(action.Template) != 0 || call.run.Tainted() {
		return nil, ErrProgramScheduleRefused
	}
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return nil, err
	}
	if SidecarActionKind(stored.Action.GetKind()) != action.Kind {
		return nil, ErrProgramScheduleRefused
	}
	review, err := self.programStandingReview(ctx, call)
	if err != nil {
		return nil, err
	}
	if !programStandingActionCovered(review.scope, call.toolName, stored.Action, call.run.Tainted()) {
		return nil, ErrProgramScheduleRefused
	}
	review.action = stored.PayloadSha256()
	return review, nil
}

// An untainted ordinary write and an outward calendar proposal use
// the same current proof. Only the latter can have an action digest.
func (self *Sidecar) programStandingReview(ctx context.Context, call *HarnessCall) (*programStandingDecision, error) {
	if call == nil {
		return nil, ErrProgramScheduleRefused
	}
	return self.programStandingReviewOf(ctx, call.run, call.toolName, nil)
}

// The native branch pass is an internal execution step. It cannot invent a tool call or
// bypass the current standing approval, active claim, manifest and owner read.
// Every run of this device writes to the one vault. An entry of another run that lands
// between two reads of a review has it read everything again: given up there, an action
// the person approved would wait for her or be refused.
func (self *Sidecar) programStandingReviewOf(ctx context.Context, run *HarnessRun, tool string, branch *programBranchProof) (*programStandingDecision, error) {
	var decision *programStandingDecision
	err := programScheduleSettle(ctx, func() (err error) {
		decision, err = self.programStandingReviewOnce(ctx, run, tool, branch)
		return err
	})
	if err != nil {
		return nil, err
	}
	return decision, nil
}

// One read of all that a review rests on, errProgramScheduleMoved where the vault changed under it.
func (self *Sidecar) programStandingReviewOnce(ctx context.Context, run *HarnessRun, tool string, branch *programBranchProof) (*programStandingDecision, error) {
	if run == nil || run.schedule == nil || !run.scheduleRestricted || run.Tainted() ||
		ctx.Value(approvalScheduleContextKey{}) != run.schedule || ctx.Err() != nil {
		return nil, ErrProgramScheduleRefused
	}
	origin := run.schedule
	if !origin.activeScheduledCall(run) {
		return nil, ErrProgramScheduleRefused
	}
	grant, err := self.programScheduleApproval(ctx, origin.approval)
	if err != nil {
		return nil, err
	}
	standing, err := self.ProgramStanding()
	if err != nil {
		return nil, err
	}
	record, store, err := standing.open()
	if err != nil {
		return nil, err
	}
	store.scheduleReader = record.writer.sidecarId
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, err
	}
	runner := record.writer.sidecarId
	head := view.history.heads[origin.schedule]
	if !view.history.running(head, runner, origin.root) {
		return nil, ErrProgramScheduleRefused
	}
	runs := map[Id]Id{run.Id(): run.AgentId()}
	if branch != nil {
		if branch.running != run || !branch.observed() || branch.owner.Member != grant.member || branch.owner.Holder != runner ||
			branch.owner.Vault != view.vaultId {
			return nil, ErrProgramScheduleRefused
		}
		source := branch.version.Thread.Source
		if !view.history.finishedBranchRun(head, runner, *source.RunId) {
			return nil, ErrProgramScheduleRefused
		}
		runs[*source.RunId] = *source.AgentId
	}

	view, err = view.openScheduledRuns(ctx, runs)
	if err != nil {
		return nil, err
	}
	head = view.history.heads[origin.schedule]
	if !view.history.running(head, runner, origin.root) {
		return nil, ErrProgramScheduleRefused
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return nil, err
	}
	actionId := ApprovalActionId(origin.approval, grant.action)
	if !bytes.Equal(activation.actionId, actionId[:]) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	checked, err := standing.Check(ctx, origin.approval, grant.action, head.body)
	if err != nil {
		return nil, err
	}
	scope := checked.Scope
	if checked.Verdict != ProgramStandingProceed || scope == nil || scope.Schedule.ManifestSha256 != origin.manifest ||
		scope.Schedule.ProgramId != origin.program || scope.Schedule.ScheduleId != origin.schedule ||
		scope.RunBudget.Amount < origin.runNanoUsd || scope.MonthBudget.Amount < origin.monthNanoUsd ||
		!scope.CoversTool(tool) {
		return nil, ErrProgramScheduleRefused
	}
	if err := view.scheduledRoot(ctx, run.Id(), run.AgentId(), origin.program, origin.schedule); err != nil {
		return nil, err
	}
	if branch != nil {
		if branch.running != run {
			return nil, ErrProgramScheduleRefused
		}
		if err := branch.admitted(ctx, view, head, checked, grant.member, runner); err != nil {
			return nil, err
		}
	}
	if !origin.activeScheduledCall(run) || ctx.Err() != nil || run.Tainted() {
		return nil, ErrProgramScheduleRefused
	}
	digest := ApprovalPayloadSha256(grant.action)
	return &programStandingDecision{member: grant.member, runner: runner, run: run.Id(), agent: run.AgentId(),
		channel: grant.channel, basis: &protocol.StandingBasis{ApprovalId: origin.approval.Bytes(), PayloadSha256: digest[:]}, scope: scope}, nil
}

// A pending or completed claim alone cannot authorize work. Only a run
// registered on the active execution may present a scheduled action.
func (self *programScheduledRun) activeScheduledCall(run *HarnessRun) bool {
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if !life.started || life.closed || life.outcome != nil || life.pauseExpired {
		return false
	}
	for _, agent := range life.agents {
		if agent.run == run {
			return true
		}
	}
	return false
}

// The private origin belongs to this daemon and this invocation. No
// remote request may introduce a basis or identify its own approver.
func (self *programScheduledRun) currentStanding(ctx context.Context, action *SidecarAction) (*programStandingDecision, error) {
	if self == nil || self.runner == nil || ctx.Value(approvalScheduleContextKey{}) != self {
		return nil, ErrProgramScheduleRefused
	}
	return self.runner.programStandingEvidence(ctx, action)
}

// Build the decision only from a current, locally verified action. The
// runner signs its own request after the person's durable kind 29.
func (self *programScheduledRun) signStanding(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest, pin *bridge.AuthPin) ([]byte, error) {
	proof, err := self.currentStanding(ctx, action)
	if err != nil {
		return nil, err
	}
	identity := self.runner.Identity()
	if identity == nil || identity.SidecarId != proof.runner {
		return nil, ErrProgramScheduleRefused
	}
	body, err := proof.body(request, pin)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	signed, err := self.runner.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(signed)
}
