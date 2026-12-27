//go:build !ios_extension && !sidecar_http

// The scheduled path uses the verified execution and the signed kind 29 scope. It cannot
// issue a personal Finish, answer a question, drop a thread or acquire an attached session.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The initiating and current run, granted destination and one exact thread revision. Nothing
// here is accepted from an RPC or model. An old approval id alone establishes no authority.
type programBranchProof struct {
	agent   *harnessAgent
	running *HarnessRun
	store   *ThreadStore
	owner   threadArchivePlace
	version *ThreadVersion
	grant   ProgramStandingFinish
	claimed Id
}

// A completed predecessor must have a signed claim, the same program definition and a
// witnessed terminal result. Do not infer a run from a name, an id-shaped branch or a tip.
func (self *programScheduleHistory) finishedBranchRun(head *programScheduleVersion, runner, run Id) bool {
	if self == nil || head == nil || head.body == nil || run == (Id{}) || runner == (Id{}) {
		return false
	}
	for current := head; current != nil && current.body != nil; current = self.entries[recordIdOf(current.body.GetReplaces())] {
		body := current.body
		// it may have been paused in between, and set going again under the same approval
		going := body.GetState() == programScheduleStateActive || current != head && body.GetState() == programScheduleStatePaused
		if !going || !bytes.Equal(body.GetApprovalId(), head.body.GetApprovalId()) ||
			!bytes.Equal(body.GetScheduleId(), head.body.GetScheduleId()) || !bytes.Equal(body.GetProgramId(), head.body.GetProgramId()) ||
			!bytes.Equal(body.GetRunnerSidecarId(), runner[:]) || !bytes.Equal(body.GetManifestSha256(), head.body.GetManifestSha256()) {
			return false
		}
		if !bytes.Equal(body.GetLastRunId(), run[:]) {
			continue
		}
		if body.GetLastOutcome() == ProgramScheduleSkippedBusy || body.GetLastOutcome() == ProgramScheduleSkippedLate || body.GetLastOutcome() == ProgramScheduleSkippedLimit {
			continue
		}
		previous := self.entries[recordIdOf(body.GetReplaces())]
		return body.GetLastOutcome() == ProgramScheduleCompleted && current.writer == runner &&
			programRunnerTransition(runner, previous, body) && self.running(previous, runner, run)
	}
	return false
}

// Only one clean, original branch observation from this holder may be considered. A fork,
// unacknowledged local write, guessed source, later repair or conflicting tip stays visible.
func (self *programBranchProof) observed() bool {
	if self == nil || self.running == nil || self.running.schedule == nil || self.version == nil ||
		self.version.Thread == nil || self.owner.Member == (Id{}) || self.owner.Holder == (Id{}) || self.owner.Vault == (Id{}) {
		return false
	}
	v := self.version
	t := v.Thread
	origin := self.running.schedule
	return v.EntryId != (Id{}) && v.WriterSidecarId == self.owner.Holder && v.Replaces == nil && !v.Pending && !v.Flagged && !v.Forked &&
		t.Id != (Id{}) && t.Found && t.Kind == ThreadKindWork && t.What == ThreadWhatChildBranch &&
		!t.Unverified && t.State == ThreadStateOpen && t.WaitsOn == ThreadWaitsOnPerson &&
		t.Where.Oid != nil && *t.Where.Oid != (EvsGitOid{}) && t.Where.Count > 0 &&
		t.Source.Kind == ThreadSourceRun && t.Source.RunId != nil && t.Source.AgentId != nil &&
		*t.Source.RunId != (Id{}) && *t.Source.RunId != origin.root && *t.Source.AgentId != (Id{}) &&
		self.running.Id() == origin.root && self.running.scheduleRestricted && !self.running.Tainted() &&
		self.grant.valid(DefaultProgramActionSettings()) && self.grant.Repository == t.Where.Repository &&
		self.grant.Branch == t.Where.Branch && self.grant.Destination == t.Where.Repository &&
		self.grant.Remote == "origin" && self.grant.Practice == ThreadFinishMerge && self.grant.Target == string(EvsMainRefName) &&
		slices.Contains(origin.threads.grants, self.grant)
}

// Check the historical producer through the same synchronized vault as the live standing spend.
// A mutable tool scope cannot reintroduce a destination excluded by either approved scope.
// nil admits it. Another entry since view was read refuses nothing (errProgramScheduleMoved).
func (self *programBranchProof) admitted(ctx context.Context, view *programScheduleView, head *programScheduleVersion, checked *ProgramStandingStart, member, runner Id) error {
	if !self.observed() || view == nil || view.vaultId != self.owner.Vault || member != self.owner.Member || runner != self.owner.Holder ||
		checked == nil || checked.Scope == nil || checked.Version == nil || checked.Version.Program == nil {
		return ErrProgramScheduleRefused
	}
	origin := self.running.schedule
	source := self.version.Thread.Source
	definition := checked.Version.Program
	if checked.Version.EntryId != origin.version || definition.Id != origin.program || definition.Kind != ProgramKindPrompt ||
		definition.Parent != nil || definition.Source != "" || definition.Template != nil || checked.Scope.Template != nil || checked.Scope.Schedule.RunnerSidecarId != runner ||
		!slices.Contains(checked.Scope.Scope.FinishThreads, self.grant) ||
		!view.history.finishedBranchRun(head, runner, *source.RunId) {
		return ErrProgramScheduleRefused
	}
	if err := view.scheduledRoot(ctx, *source.RunId, *source.AgentId, origin.program, origin.schedule); err != nil {
		return err
	}
	observed, moved := false, false
	err := view.record.Reader().viewSynced(ctx, view.vaultId, nil, func(log *recordReadLog) {
		if log == nil {
			return
		}
		if moved = !log.complete || log.searchRevision != view.catalog.revision; moved {
			return
		}
		for _, entry := range log.ordered {
			if !programScheduleHasHeader(entry) {
				return
			}
			if entry.EntryId != self.version.EntryId {
				continue
			}
			if entry.Kind() != RecordKindThread || entry.State != RecordEntryLive || entry.Flagged || entry.BodyInvalid {
				return
			}
			header := entry.Header.Header
			observed = RecordSource(header.GetSource()) == RecordSourceObserved &&
				bytes.Equal(header.GetWriterSidecarId(), runner[:]) && bytes.Equal(header.GetRunId(), source.RunId[:])
			return
		}
	})
	if err != nil {
		return err
	}
	if moved {
		return errProgramScheduleMoved
	}
	if !observed || ctx.Err() != nil {
		return ErrProgramScheduleRefused
	}
	return view.store.checkReadVault(ctx, view.vaultId)
}

// Re-read the exact record and active grant before each effect and within the final CAS.
// A failed sync, revoked runner or authority change is a refusal, never a fallback.
func (self *programBranchProof) current(ctx context.Context) error {
	if !self.observed() || self.store == nil || ctx.Err() != nil ||
		self.agent == nil || self.agent.run != self.running || !self.agent.holdsProgramSession(ctx, self.owner) {
		return ErrProgramScheduleRefused
	}
	run := self.running
	origin := run.schedule
	if origin.runner == nil || !origin.activeScheduledCall(run) || origin.checkWindow(ctx) != nil ||
		!slices.Contains(origin.tools, HarnessToolGit) {
		return ErrProgramScheduleRefused
	}
	rows, syncErr, err := self.store.newest(ctx)
	if err != nil || syncErr != nil {
		return errors.Join(err, syncErr)
	}
	row := rows[self.version.Thread.Id]
	expect, state := self.version.EntryId, ThreadStateOpen
	if self.claimed != (Id{}) {
		expect, state = self.claimed, ThreadStateFinishing
	}
	if row == nil || row.EntryId != expect || row.Thread == nil || row.Thread.State != state ||
		row.Flagged || row.Forked || row.Pending || row.WriterSidecarId != self.owner.Holder {
		return ErrThreadReviewChanged
	}
	decision, err := origin.runner.programStandingReviewOf(ctx, run, HarnessToolGit, self)
	if err != nil {
		return err
	}
	if decision == nil || decision.run != run.Id() || decision.agent != run.AgentId() ||
		decision.basis == nil || !bytes.Equal(decision.basis.GetApprovalId(), origin.approval[:]) ||
		decision.member != self.owner.Member || decision.runner != self.owner.Holder || run.Tainted() ||
		origin.checkWindow(ctx) != nil || !origin.activeScheduledCall(run) || !self.agent.holdsProgramSession(ctx, self.owner) {
		return ErrProgramScheduleRefused
	}
	return nil
}

// Even an eligible branch cannot supply an external credential, unrelated agent or a
// replacement source. Only a fresh first push of this run's own exact commits is admissible.
func (self *programBranchProof) checkPush(statement *EvsVerifiedStatement, metadata *protocol.EvsSealedMetadata) error {
	if self == nil || !self.observed() || statement == nil || statement.Statement == nil || statement.Version != 1 || metadata == nil {
		return ErrProgramScheduleRefused
	}
	t := self.version.Thread
	push := statement.Statement.Push
	history := metadata.GetGit()
	author := metadata.GetProvenance()
	if push == nil || !bytes.Equal(metadata.GetRefName(), []byte(t.Where.Branch)) || !bytes.Equal(push.GetSignerSidecarId(), self.owner.Holder[:]) || author == nil ||
		!bytes.Equal(author.GetAgentId(), t.Source.AgentId[:]) || author.GetTainted() || len(metadata.GetSignedImport()) != 0 ||
		history == nil || len(history.GetOldTip()) != 0 || !bytes.Equal(history.GetNewTip(), t.Where.Oid[:]) ||
		len(metadata.GetCommits()) != int(t.Where.Count) {
		return ErrProgramScheduleRefused
	}
	return nil
}

// A proof cannot authorize a second repository, a second action after a failure or a changed
// tip. The native updater generates only a merge against this verified EVS source and target.
func (self *programBranchProof) finish(ctx context.Context, runner *threadMemberFinish) error {
	if runner == nil || !self.observed() || self.current(ctx) != nil {
		return ErrProgramScheduleRefused
	}
	source, ok := self.store.log.(*threadRecordLog)
	if !ok || source.record == nil || source.record.writer.sidecarId != self.owner.Holder {
		return ErrProgramScheduleRefused
	}
	record, err := self.running.schedule.runner.Record()
	if err != nil || record != source.record {
		return ErrProgramScheduleRefused
	}
	runner.program = self
	version := self.version
	step, err := runner.Inspect(ctx, version.clone(), self.grant.Practice)
	if err != nil {
		return err
	}
	if step == nil || step.Conflict || step.Thread != threadReviewId(version.Thread.Id) ||
		step.Version != threadReviewId(version.EntryId) || step.Run != threadReviewId(*version.Thread.Source.RunId) ||
		step.Tip != version.Thread.Where.Oid.String() || step.Session != "" ||
		!(&ThreadFinishPlan{Items: []ThreadFinishStep{*step}}).valid() ||
		self.grant != (ProgramStandingFinish{Repository: step.Repository, Branch: step.Branch, Target: step.Target,
			Remote: step.Remote, Destination: step.Destination, Practice: step.Practice}) || self.current(ctx) != nil {
		return ErrProgramScheduleRefused
	}
	claimed, err := self.store.changeReviewed(ctx, version.Thread.Id, &version.EntryId, RecordSourceObserved, func(t *Thread) error {
		if t.State != ThreadStateOpen || t.Kind != ThreadKindWork || t.What != ThreadWhatChildBranch {
			return ErrThreadReviewChanged
		}
		t.State = ThreadStateFinishing
		return nil
	})
	if err != nil {
		return err
	}
	self.claimed = claimed.EntryId
	fail := func(reason error) error {
		_, err := self.store.changeReviewed(context.WithoutCancel(ctx), version.Thread.Id, &self.claimed, RecordSourceObserved, func(t *Thread) error {
			t.State = ThreadStateOpen
			t.Next = "Review the branch. Automatic finishing stopped."
			return nil
		})
		return errors.Join(reason, err)
	}
	// A local pending change cannot reserve the branch. Require this holder's
	// actual committed claim in the same synchronized vault before preparation.
	if err := record.Flush(ctx); err != nil {
		return fail(err)
	}
	if err := self.current(ctx); err != nil {
		return fail(err)
	}
	if err := runner.Prepare(ctx, *step, nil); err != nil {
		return fail(err)
	}
	if err := self.current(ctx); err != nil {
		return fail(err)
	}
	if err := threadFinishChecks(ctx, runner, *step); err != nil {
		return fail(err)
	}
	if err := self.current(ctx); err != nil {
		return fail(err)
	}
	proof, err := runner.Publish(ctx, *step, nil)
	if err != nil {
		return fail(err)
	}
	if proof == nil || !proof.Merged || proof.Commit == nil || *proof.Commit == (EvsGitOid{}) || proof.PullRequest != "" {
		return fail(ErrThreadReviewChanged)
	}
	if err := self.current(ctx); err != nil {
		return fail(err)
	}
	closed, err := self.store.changeReviewed(ctx, version.Thread.Id, &self.claimed, RecordSourceObserved, func(t *Thread) error {
		now := self.store.Now().UnixMilli()
		t.State = ThreadStateFinished
		t.ActivityMillis = max(t.ActivityMillis, now)
		t.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: now, Evidence: ThreadEvidenceReachable, Text: "Merged " + proof.Commit.String()}
		return nil
	})
	if err != nil {
		return err
	}
	// The effect is already verified. Never repeat it or reopen an uncertain
	// receipt. Only a synchronized exact close can be included in the next
	// run's untrusted context.
	if err := record.Flush(ctx); err != nil {
		return err
	}
	rows, syncErr, err := self.store.newest(ctx)
	if err != nil || syncErr != nil {
		return errors.Join(err, syncErr)
	}
	current := rows[version.Thread.Id]
	vault, err := source.vault()
	if err != nil || vault != self.owner.Vault || current == nil || current.EntryId != closed.EntryId || current.Forked ||
		current.Pending || current.Flagged || current.WriterSidecarId != self.owner.Holder ||
		current.Thread == nil || current.Thread.State != ThreadStateFinished || current.Thread.Close == nil ||
		current.Thread.Close.By != ThreadCloserEvidence || current.Thread.Close.Evidence != ThreadEvidenceReachable {
		return ErrThreadReviewChanged
	}
	return nil
}

// Only the active registered root is allowed to visit this pass, once. A later or unrelated
// invocation gets no entry point. The person still sees every refused case in the ordinary list.
func (self *harnessAgent) finishPreviousProgramBranches(ctx context.Context) {
	if self.run == nil || self.run.schedule == nil || self.run.Tainted() || self.parent != nil ||
		self.harness == nil || self.harness.threads == nil || self.harness.threads.work.member == nil {
		return
	}
	run := self.run
	origin := run.schedule
	if origin.root != run.Id() || ctx.Value(approvalScheduleContextKey{}) != origin ||
		!origin.activeScheduledCall(run) || !self.sessionHeld(ctx) {
		return
	}
	grants := func() []ProgramStandingFinish {
		state := &origin.threads
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		if state.attempted {
			return nil
		}
		state.attempted = true
		return slices.Clone(state.grants)
	}()
	if len(grants) == 0 {
		return
	}
	local, ok := self.harness.threads.store.(*harnessSidecarThreads)
	if !ok || local.sidecar != origin.runner {
		return
	}
	owner, _, err := local.archivePlace()
	if err != nil {
		return
	}
	store, err := self.harness.threadDecisionStore()
	if err != nil {
		return
	}
	versions, err := store.List(ctx)
	if err != nil {
		return
	}
	for _, grant := range grants {
		var candidate *programBranchProof
		for _, v := range versions {
			attempt := &programBranchProof{agent: self, running: run, owner: owner, version: v, grant: grant, store: store}
			if !attempt.observed() {
				continue
			}
			if candidate != nil {
				return
			}
			candidate = attempt
		}
		if candidate == nil {
			continue
		}
		native, ok := self.harness.threads.work.member().(*threadMemberFinish)
		if !ok || candidate.finish(ctx, native) != nil {
			return
		}
	}
}
