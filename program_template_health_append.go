//go:build !ios_extension && !sidecar_http

// Each private check edit extends the exact direct-journal head checked
// under the program write lock. There is no generic observed replacement.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"

	"google.golang.org/protobuf/proto"
)

// One private, signed predecessor from a complete view. Its fields never
// come from a caller's reconstruction of a program or a wire message.
type templateHealthWrite struct {
	scope    programVaultScope
	head     RecordChainHead
	revision uint64
	previous *programHistoryEntry
}

// Whether the vault is past the view this was read from, or does not show writer's newest entry yet. After a whole read, a
// log with entries unread is one that another sync, cut off, has begun to read.
func (self *templateHealthWrite) moved(log *recordReadLog, writer Id) bool {
	return log != nil && (!log.complete || log.pins != nil &&
		(log.searchRevision != self.revision || log.pins.writerHeads[writer] != self.head))
}

// Caller holds programWriteLock. A journal still awaiting publication
// cannot stand in for a committed activation, claim or definition.
func (self *ProgramStore) healthWrite(ctx context.Context, id, entry Id) (*templateHealthWrite, error) {
	if self == nil || self.record == nil || id == (Id{}) || entry == (Id{}) {
		return nil, ErrProgramInvalid
	}
	scope, err := self.readableVaultScope()
	if err != nil {
		return nil, err
	}
	pending, err := self.pendingJournal(scope.vaultId)
	if err != nil {
		return nil, err
	}
	view := &programDefinitionView{}
	history, complete, err := self.syncProgramHistory(ctx, scope.vaultId, pending, view)
	if err != nil {
		return nil, err
	}
	if !complete || view.log == nil || !history.journalProved || history.unavailable[id] {
		if self.record.writer.wrotePast(scope.vaultId, pending.head) {
			// an entry of another kind, which takes no program lock, reads as a gap past the journal read above
			return nil, errProgramScheduleMoved
		}
		return nil, ErrProgramStandingHistoryUnproved
	}
	lineage := programVersionLineage(history)
	previous := lineage[entry]
	if !history.currentHealthVersion(previous) || history.uncheckedPrograms(lineage)[id] != nil || previous.version.Program.Id != id ||
		previous.version.Program.Kind != ProgramKindTemplate || previous.version.Program.Template == nil {
		return nil, ErrProgramVersionConflict
	}
	return &templateHealthWrite{scope: scope, head: pending.head, revision: view.revision, previous: previous}, nil
}

// The exact approved body is rebuilt from the predecessor. Its manifest,
// configuration, trust and favorite stay unchanged. Never write to a spool.
func (self *ProgramStore) appendHealth(ctx context.Context, write *templateHealthWrite, raw []byte, source RecordSource, runner bool) (*RecordEntryRef, error) {
	previous := write.previous
	version := previous.version
	body, err := programBodyOf(version.Program, &version.EntryId, &self.settings)
	if err != nil {
		return nil, err
	}
	body.TemplateHealthJson = bytes.Clone(raw)
	current := false
	if err := self.record.Reader().viewSynced(ctx, write.scope.vaultId, nil, func(log *recordReadLog) {
		current = log != nil && log.complete && log.searchRevision == write.revision
	}); err != nil {
		return nil, err
	}
	if !current {
		// the write comes from a whole read, so another entry or another sync, cut off, came since (moved)
		return nil, errProgramScheduleMoved
	}
	scope, err := self.readableVaultScope()
	if err != nil || scope != write.scope || source == RecordSourceApprover && runner {
		return nil, ErrProgramStandingHistoryUnproved
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	refs, err := self.record.writer.appendBoundDraft(&RecordDraft{
		Kind: RecordKindProgram, Source: source, NoSession: true, Body: body, LogId: &scope.vaultId, Content: []*RecordContentRef{&previous.ref},
	}, &write.head, &scope.vaultId, runner, true)
	if errors.Is(err, errRecordHeadChanged) {
		return nil, errors.Join(errProgramScheduleMoved, err)
	}
	if err != nil {
		return nil, err
	}
	if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != scope.vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	return refs[0], nil
}

// Reconstruct the one confirmed tap from its still-current sealed entry.
// The output from the initial review is a comparison, never a replacement
// supplied directly by the UI. Another entry between the read and the write
// has both made again, and the tap still holds for that sealed entry alone.
func (self *ProgramStore) replaceTemplateHealth(ctx context.Context, request *ProgramTemplateCheckRequest, resume bool, reviewed []byte) error {
	if self == nil || self.record == nil || request == nil || self.scheduleReader != (Id{}) || len(reviewed) == 0 {
		return ErrProgramConfirmationRequired
	}
	// ProgramStore.put's order: what allows the write, then the person, then the write
	saving := &harnessSaving{save: HarnessSaveProgram, content: slices.Concat(request.ProgramId.Bytes(), request.EntryId.Bytes(), reviewed)}
	gate, err := self.saver.openHarnessSave(saving)
	if err != nil {
		return err
	}
	if gate.waits(nil) {
		var vaultId Id
		var name string
		if err := programScheduleSettle(ctx, func() error {
			var err error
			vaultId, name, err = self.writeTemplateHealth(ctx, request, resume, reviewed, false)
			return err
		}); err != nil {
			return err
		}
		saving.facts = harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.name(ApprovalLineProgram, name).whole(HarnessSaveFactVersion, string(reviewed))
		})
		if err := gate.confirm(ctx, vaultId); err != nil {
			return err
		}
	}
	return programScheduleSettle(ctx, func() error {
		_, _, err := self.writeTemplateHealth(ctx, request, resume, reviewed, true)
		return err
	})
}

// One read of the replacement's checks and, with writes set, one write of its record, errProgramScheduleMoved and
// nothing written where another entry came between. Answers the vault it belongs to and the program's name.
func (self *ProgramStore) writeTemplateHealth(ctx context.Context, request *ProgramTemplateCheckRequest, resume bool, reviewed []byte, writes bool) (Id, string, error) {
	self.record.programWriteLock.Lock()
	defer self.record.programWriteLock.Unlock()
	write, err := self.healthWrite(ctx, request.ProgramId, request.EntryId)
	if err != nil {
		return Id{}, "", err
	}
	version := write.previous.version
	limit := self.settings.TemplateMaxByteCount
	next, err := request.change(version, version.health, resume, true, limit)
	if err != nil {
		return Id{}, "", err
	}
	if err := version.health.checkReplacement(version.Program.Template, next, reviewed, limit); err != nil {
		return Id{}, "", err
	}
	if err := version.health.checkPersonalReplay(version, reviewed, limit); err != nil {
		return Id{}, "", err
	}
	if !self.templatePersonalWrite(write.scope) {
		return Id{}, "", ErrProgramPersonAct
	}
	if writes {
		_, err = self.appendHealth(ctx, write, reviewed, RecordSourceApprover, false)
	}
	return write.scope.vaultId, version.Program.Name, err
}

// Bind the single run and its activation to the committed schedule claim.
// Skips may advance a wake, but do not replace the claim itself.
func (self *programScheduleView) healthOrigin(start *ProgramScheduledStart, runner Id) (*templateHealthOrigin, error) {
	if start == nil || start.Approval == nil || start.Approval.Template == nil || start.Version == nil || start.Version.Program == nil ||
		start.RunId == (Id{}) || start.ApprovalId == (Id{}) || self == nil || self.history == nil {
		return nil, ErrProgramScheduleRefused
	}
	schedule := start.Approval.Schedule
	head := self.history.heads[schedule.ScheduleId]
	if !self.history.running(head, runner, start.RunId) {
		return nil, ErrProgramScheduleRefused
	}
	active, err := self.history.activation(head)
	if err != nil {
		return nil, err
	}
	for row := head; row != nil && row != active; row = self.history.entries[recordIdOf(row.body.GetReplaces())] {
		previous := self.history.entries[recordIdOf(row.body.GetReplaces())]
		if row.body.GetLastOutcome() == ProgramScheduleRunning && bytes.Equal(row.body.GetLastRunId(), start.RunId[:]) &&
			programRunnerTransition(runner, previous, row.body) {
			return &templateHealthOrigin{ScheduleId: schedule.ScheduleId, ApprovalId: start.ApprovalId, ActivationId: active.entryId, ClaimId: row.entryId, RunId: start.RunId}, nil
		}
	}
	return nil, ErrProgramStandingHistoryUnproved
}

// Save what one run found. The proof names pushed entries alone, and so does
// the review that follows, while a signed entry waits in this device's journal
// for its writer's next push: send the run's claim before, and the observation
// after, or a run that finished sooner is lost. An entry that comes between,
// such as another schedule's of the same minute, takes both steps again.
func (self *ProgramScheduler) observeTemplateChecks(ctx context.Context, start *ProgramScheduledStart, changes []templateObservation) (Id, error) {
	if self == nil || self.runner == nil || self.review == nil || self.Standing == nil || self.Decision == nil || self.Eligible == nil || len(changes) == 0 {
		return Id{}, ErrProgramScheduleRefused
	}
	record, store, err := self.openRunner()
	if err != nil {
		return Id{}, err
	}
	var receipt *RecordEntryRef
	if err := programScheduleSettle(ctx, func() error {
		view, err := self.read(ctx, record, store)
		if err != nil {
			return err
		}
		proof, err := view.healthOrigin(start, self.RunnerId)
		if err != nil {
			return err
		}
		// the writer sends in order, so its head stands for the claim before it
		if err := record.Land(ctx, []*RecordEntryRef{{LogId: view.vaultId, EntryId: proof.ClaimId, Seq: view.catalog.head.Seq}}); err != nil {
			return err
		}
		receipt, err = self.appendTemplateChecks(ctx, record, store, start, changes)
		return err
	}); err != nil {
		return Id{}, err
	}
	if err := record.Land(ctx, []*RecordEntryRef{receipt}); err != nil {
		return Id{}, err
	}
	return receipt.EntryId, nil
}

// Recheck live authority separately from historical replay. A callback
// cannot enter the member write lock or manufacture an incarnation route.
func (self *ProgramScheduler) appendTemplateChecks(ctx context.Context, record *SidecarRecord, store *ProgramStore, start *ProgramScheduledStart, changes []templateObservation) (*RecordEntryRef, error) {
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, err
	}
	proof, err := view.healthOrigin(start, self.RunnerId)
	if err != nil {
		return nil, err
	}
	pin := record.writer.auth().Pin()
	if pin == nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	active := view.history.entries[proof.ActivationId]
	result := &ProgramScheduleResult{RunId: start.RunId, Due: start.Due}
	checked, err := self.checked(ctx, proof.ScheduleId, result, active)
	if err != nil {
		return nil, err
	}
	if checked.Version.EntryId != start.Version.EntryId || checked.ApprovalId != start.ApprovalId ||
		!reflect.DeepEqual(checked.Approval, start.Approval) || checked.Version.Program == nil ||
		!checked.Version.Program.matchesTemplateApproval(checked.Approval.Template) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	write, err := store.healthWrite(ctx, checked.Version.Program.Id, checked.Version.EntryId)
	if err != nil {
		return nil, err
	}
	if write.scope.vaultId != view.vaultId {
		return nil, ErrProgramStandingHistoryUnproved
	}
	if write.revision != view.catalog.revision || write.head != view.catalog.head {
		return nil, errProgramScheduleMoved
	}
	auth := record.writer.auth()
	var proved, moved bool
	if err := record.Reader().viewPinned(ctx, view.vaultId, func(log *recordReadLog, pins *recordPins) {
		moved = write.moved(log, self.RunnerId)
		if log == nil || log.searchRevision != write.revision || log.pins == nil || log.pins.writerHeads[self.RunnerId] != write.head {
			return
		}
		heads, err := templateHealthHeads(log, pins, auth)
		if err != nil {
			return
		}
		proof.Heads = heads
		if _, _, err := proof.running(view.catalog, self.RunnerId); err != nil {
			return
		}
		// Require both the activation and the running claim to be visible
		// in the verified history, including on this device.
		claim := view.history.entries[proof.ClaimId]
		proved = claim != nil && log.leafEntries[claim.leaf] != nil && log.leafEntries[active.leaf] != nil
	}); err != nil {
		return nil, err
	}
	if moved {
		return nil, errProgramScheduleMoved
	}
	if !proved {
		return nil, ErrProgramStandingHistoryUnproved
	}
	version := write.previous.version
	template := version.Program.Template
	limit := store.settings.TemplateMaxByteCount
	next, err := version.health.observed(template, changes, limit)
	if err != nil {
		return nil, err
	}
	next.Observed = proof
	raw, err := next.encode(template, limit)
	if err != nil {
		return nil, err
	}
	if err := version.health.checkObservedReplay(template, raw, limit); err != nil {
		return nil, err
	}
	if !start.Deadline.IsZero() && !clockOrReal(self.Clock).Now().Before(start.Deadline) {
		return nil, ErrProgramSchedulePausedTimeout
	}
	if !proto.Equal(pin, record.writer.auth().Pin()) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	_, ordinary := auth.Member(self.RunnerId)
	return store.appendHealth(ctx, write, raw, RecordSourceObserved, !ordinary)
}
