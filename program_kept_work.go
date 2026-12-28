//go:build !ios_extension && !sidecar_http

// A program keeps its plan's graph (DESIGN-COMPUTE §34.8; §29.4's Steps, Program.DeclaredWork here), so Run again fans
// out as the run before it did:
//
//	kept     the plan the person's Go approved (§33.11), every step back to do, as the prompt program's next version
//	         once that run settles. The Go is the person's act, which a later version needs (S-PROGRAMS-7), so a plan
//	         nobody approved is not kept; nor one of a tainted run, one open to new steps, or one that holds text the
//	         record would redact. A version whose plan is already this one stands. In a browser the page could say Go
//	         itself, so the version takes the person's presence key there, as every one does (owner decision 1183): they
//	         have the save's own time to answer, and nothing of the run waits for it
//	started  a run of a program with a declared graph begins from it: journaled as the run's own work before its first
//	         model call, so each step whose needs are met launches at once, under a launch's ordinary checks. A program
//	         set to plan first, or another's whose prompt asks for it, stops at the declared plan's card, and nothing
//	         starts before Go; a plan kept from the person's own /plan had its Go
//
// Either way the plan stays the agent's claim: the run's agent may report another with work_plan.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// The journal entry that starts a run from its program's declared plan, its data work_plan's own arguments.
const harnessProgramWorkEntry = "ur_program_work"

// Keeps a prompt program's approved plan, beside HarnessPrograms: ProgramSession on a Sidecar.
type harnessProgramWork interface {
	// Writes plan as the program's declared work where its newest version declares another. The caller answers for
	// the person's approval.
	KeepProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) error
	// Whether KeepProgramWork asks the person first and waits for their answer, as in a browser.
	AsksForProgramWork() bool
}

var _ harnessProgramWork = (*ProgramSession)(nil)

// A plan as a run starts it, sharing nothing with plan: every step to do, with no note or count of an earlier run. Nil
// where no step says when it can run, since such a list gives a run nothing to fan out by.
func programStartingWork(plan *AgentWorkPlan) *AgentWorkPlan {
	if plan == nil || plan.OpenEnded || !slices.ContainsFunc(plan.Steps, func(step AgentWorkStep) bool { return step.graphStep() }) {
		return nil
	}
	work := &AgentWorkPlan{Goal: plan.Goal, Steps: slices.Clone(plan.Steps)}
	for i := range work.Steps {
		step := &work.Steps[i]
		step.State, step.Note, step.Count = AgentWorkTodo, "", nil
	}
	return work
}

// See harnessProgramWork.
func (self *ProgramSession) AsksForProgramWork() bool {
	store, err := self.store()
	return err == nil && store != nil && store.saver.asksInBrowser()
}

// See harnessProgramWork. A write the writer's head or another version moved under is tried again, as a first version
// is, up to PromptWriteCount writes in PromptRecordTimeout, the time of the person's answer not counted.
func (self *ProgramSession) KeepProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) error {
	work := programStartingWork(plan)
	if work == nil {
		return nil
	}
	settings := self.settings.declaredWorkSettings()
	encoded, err := encodeProgramDeclaredWork(work, settings)
	if err != nil {
		return err
	}
	redactor, err := self.redactor()
	if err != nil || redactor == nil {
		return ErrProgramVaultUnavailable
	}
	if redacted, _ := redactor.RedactKind(RecordKindProgram, encoded); !bytes.Equal(redacted, encoded) {
		return fmt.Errorf("%w: the plan holds text the record redacts", ErrProgramInvalid)
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	if store == nil {
		return ErrProgramVaultUnavailable
	}
	bound := &programWriteBound{left: self.settings.PromptRecordTimeout}
	err = fmt.Errorf("%w: no write attempted", ErrProgramJournalUnavailable)
	for range max(self.settings.PromptWriteCount, 0) {
		err = self.keepWork(ctx, store, programId, work, encoded, bound)
		if !errors.Is(err, ErrProgramJournalUnavailable) && !errors.Is(err, ErrProgramVersionConflict) || ctx.Err() != nil || bound.over() {
			break
		}
	}
	return err
}

// One attempt against the program's newest version, its reads and writes within bound.
func (self *ProgramSession) keepWork(ctx context.Context, store *ProgramStore, programId Id, work *AgentWorkPlan, encoded []byte, bound *programWriteBound) error {
	readCtx, done := bound.step(ctx)
	version, err := store.Get(readCtx, programId)
	done()
	if err != nil {
		return err
	}
	if version == nil || version.Program == nil {
		return ErrProgramNotFound
	}
	if version.Program.Kind != ProgramKindPrompt {
		// an import, a template or an export declares its own plan, which only its editor changes
		return nil
	}
	held, err := encodeProgramDeclaredWork(version.Program.DeclaredWork, self.settings.declaredWorkSettings())
	if err != nil || bytes.Equal(held, encoded) {
		return err
	}
	program := *version.Program
	program.DeclaredWork = work
	replaces := version.EntryId
	_, err = store.Put(ctx, &ProgramPutArgs{Program: &program, Replaces: &replaces, Source: RecordSourceApprover, Confirmed: true, save: HarnessSaveProgram, bound: bound})
	return err
}

// Whether the version is previous with nothing changed but its plan, one a Go can have kept. An edit of the graph that
// changes the name, an agent or a preference beside it is not.
func (self *ProgramVersion) keepsPlanOver(previous *ProgramVersion) bool {
	if programStartingWork(self.Program.DeclaredWork) == nil {
		return false
	}
	kept, held := *self.Program, *previous.Program
	kept.DeclaredWork, held.DeclaredWork = nil, nil
	return reflect.DeepEqual(kept, held)
}

// Holds the plan the person just approved until the run settles, when the record's write meets none of the run's own.
func (self *harnessAgent) approveProgramWork() {
	if self.parent != nil || self.spec.Program == nil {
		return
	}
	plan, _ := self.run.work.deadlinePlan()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.approvedWork = programStartingWork(plan)
}

// Keeps the run's approved plan with its program. A write that does not land leaves the program as it stood, and the
// person's next Go tries again. Where the person is asked first, the run goes on beside the question and may close before
// the answer. The question ends with the Harness, and where the run asks about the plan of a later Go in its place.
func (self *harnessAgent) keepProgramWork(ctx context.Context) {
	self.stateLock.Lock()
	work := self.approvedWork
	self.approvedWork = nil
	self.stateLock.Unlock()
	keeper, ok := self.harness.programs.(harnessProgramWork)
	if work == nil || !ok || self.run.Tainted() {
		return
	}
	program := *self.spec.Program
	keep := func(ctx context.Context) {
		if err := keeper.KeepProgramWork(ctx, program, work); err != nil {
			self.harness.log.Warningf("[harness]a program's approved plan was not kept: %v", err)
		}
	}
	if !keeper.AsksForProgramWork() {
		keep(context.WithoutCancel(ctx))
		return
	}
	askCtx, cancel := context.WithCancel(self.harness.followCtx)
	self.stateLock.Lock()
	earlier := self.endWorkQuestion
	self.endWorkQuestion = cancel
	self.stateLock.Unlock()
	if earlier != nil {
		earlier()
	}
	self.harness.beside(func(context.Context) {
		defer cancel()
		keep(askCtx)
	})
}

// Starts the run's work from its program's declared plan, and says whether it did.
func (self *harnessAgent) startProgramWork(ctx context.Context, messages *[]*HarnessPiMessage) (bool, error) {
	plan := self.programWork
	self.programWork = nil
	if plan == nil {
		return false, nil
	}
	settings := self.harness.workSettings()
	data, err := json.Marshal(plan)
	if err != nil {
		return false, err
	}
	update, err := decodeAgentWorkUpdate(AgentToolWorkPlan, data, settings)
	if err != nil {
		return false, err
	}
	if self.harness.settings.ProgramPlanByteCount < len(data) {
		if data, err = json.Marshal(string(data)); err != nil {
			return false, err
		}
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessProgramWorkEntry, data)
	if err := self.journalWith(ctx, entry, nil, self.run.Tainted(), "program plan"); err != nil {
		return false, err
	}
	if _, err := self.run.work.apply(ctx, entry.Id(), update, entry.Timestamp(), settings); err != nil {
		return false, err
	}
	at := self.harness.clock.Now()
	owner := self.workEntryAgent()
	owner.workActivity.observePlan(self.id, self == owner, self.run.workUpdate(at, settings), at, false)
	if err := self.observeDeadlineSteps(ctx); err != nil {
		return false, err
	}
	self.acceptDeadlinePlan(at)
	if err := self.journalDeadlines(ctx); err != nil {
		return false, err
	}
	self.workChanged()
	_, card := self.currentPlan()
	return true, self.steerAmplifier(ctx, nil, "This program keeps the plan below, and this run starts from it. A step with a child agent starts by itself once every step it needs is done. Take the other steps as they become ready, and report changes with work_plan.\n"+card, messages)
}

// Replays the plan a run started from.
func (self *HarnessRun) replayProgramWork(ctx context.Context, entry *HarnessPiEntry, settings *AgentWorkSettings) error {
	var data json.RawMessage
	if !entry.object.decode("data", &data) {
		return ErrHarnessWorkHistory
	}
	// a long plan, as its text
	text := ""
	if json.Unmarshal(data, &text) == nil {
		data = json.RawMessage(text)
	}
	update, err := decodeAgentWorkUpdate(AgentToolWorkPlan, data, settings)
	if err != nil {
		return ErrHarnessWorkHistory
	}
	if _, err := self.work.apply(ctx, entry.Id(), update, entry.Timestamp(), settings); err != nil {
		return ErrHarnessWorkHistory
	}
	return nil
}
