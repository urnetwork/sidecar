//go:build !ios_extension && !sidecar_http

// A program keeps its plan's graph (DESIGN-COMPUTE §34.8; §29.4's Steps, Program.DeclaredWork here), so Run again fans
// out as the run before it did:
//
//	kept     the plan the person's Go approved (§33.11), every step back to do, as the prompt program's next version
//	         once that run settles. The Go is the person's act, which a later version needs (S-PROGRAMS-7), so a plan
//	         nobody approved is not kept; nor one of a tainted run, one open to new steps, or one that holds text the
//	         record would redact. A version whose plan is already this one stands. A browser saves nothing that a later
//	         run follows without the person's presence key, so there the Go asks for it, beside the run, which doesn't
//	         wait: the version is written once they answered and the run settled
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
	// Whether the person confirms that write with their presence key first, as in a browser.
	asksProgramWork() bool
	// Has them confirm it now, and answers KeepProgramWork's write for later: nil where the program already keeps plan.
	confirmProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) (func(ctx context.Context) error, error)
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
func (self *ProgramSession) KeepProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) error {
	work, encoded, store, err := self.keptWork(plan)
	if err != nil || work == nil {
		return err
	}
	return self.landWork(ctx, func(ctx context.Context) error {
		args, err := self.workVersion(ctx, store, programId, work, encoded)
		if err != nil || args == nil {
			return err
		}
		if _, err = store.Put(ctx, args); errors.Is(err, ErrProgramVersionConflict) {
			// a version that has yet to leave is one that the next try doesn't read otherwise
			return errors.Join(err, store.record.Flush(ctx))
		}
		return err
	})
}

// See harnessProgramWork.
func (self *ProgramSession) asksProgramWork() bool {
	store, err := self.store()
	return err == nil && store != nil && store.saver.asksInBrowser()
}

// See harnessProgramWork. The program's first version, or a newer one, may not have left yet: it is sent and read then.
func (self *ProgramSession) confirmProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) (func(ctx context.Context) error, error) {
	work, encoded, store, err := self.keptWork(plan)
	if err != nil || work == nil {
		return nil, err
	}
	ask := func() (func(context.Context) (*RecordEntryRef, error), error) {
		args, err := self.workVersion(ctx, store, programId, work, encoded)
		if err != nil || args == nil {
			return nil, err
		}
		_, write, err := store.ask(ctx, args, nil)
		return write, err
	}
	write, err := ask()
	if errors.Is(err, ErrProgramNotFound) || errors.Is(err, ErrProgramVersionConflict) {
		if err := store.record.Flush(ctx); err != nil {
			return nil, err
		}
		write, err = ask()
	}
	if err != nil || write == nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		return self.landWork(ctx, func(ctx context.Context) error {
			_, err := write(ctx)
			return err
		})
	}, nil
}

// What a program keeps of plan, also as the record holds it, and the store it goes to. Nil for a plan that starts nothing.
func (self *ProgramSession) keptWork(plan *AgentWorkPlan) (*AgentWorkPlan, []byte, *ProgramStore, error) {
	work := programStartingWork(plan)
	if work == nil {
		return nil, nil, nil, nil
	}
	encoded, err := encodeProgramDeclaredWork(work, self.settings.declaredWorkSettings())
	if err != nil {
		return nil, nil, nil, err
	}
	redactor, err := self.redactor()
	if err != nil || redactor == nil {
		return nil, nil, nil, ErrProgramVaultUnavailable
	}
	if redacted, _ := redactor.RedactKind(RecordKindProgram, encoded); !bytes.Equal(redacted, encoded) {
		return nil, nil, nil, fmt.Errorf("%w: the plan holds text the record redacts", ErrProgramInvalid)
	}
	store, err := self.store()
	if err != nil {
		return nil, nil, nil, err
	}
	if store == nil {
		return nil, nil, nil, ErrProgramVaultUnavailable
	}
	return work, encoded, store, nil
}

// Writes with write, which is tried again where the writer's head or another version moved under it, as a first version
// is: up to PromptWriteCount writes in PromptRecordTimeout.
func (self *ProgramSession) landWork(ctx context.Context, write func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, self.settings.PromptRecordTimeout)
	defer cancel()
	err := fmt.Errorf("%w: no write attempted", ErrProgramJournalUnavailable)
	for range max(self.settings.PromptWriteCount, 0) {
		err = write(ctx)
		if !errors.Is(err, ErrProgramJournalUnavailable) && !errors.Is(err, ErrProgramVersionConflict) || ctx.Err() != nil {
			break
		}
	}
	return err
}

// The version that keeps work with the program, over its newest alone: one that is saved before the write lands stands,
// since this holds nothing of it. Nil where that one keeps it, or declares its own plan.
func (self *ProgramSession) workVersion(ctx context.Context, store *ProgramStore, programId Id, work *AgentWorkPlan, encoded []byte) (*ProgramPutArgs, error) {
	version, err := store.Get(ctx, programId)
	if err != nil {
		return nil, err
	}
	if version == nil || version.Program == nil {
		return nil, ErrProgramNotFound
	}
	if version.Program.Kind != ProgramKindPrompt {
		// an import, a template or an export declares its own plan, which only its editor changes
		return nil, nil
	}
	held, err := encodeProgramDeclaredWork(version.Program.DeclaredWork, self.settings.declaredWorkSettings())
	if err != nil || bytes.Equal(held, encoded) {
		return nil, err
	}
	program := *version.Program
	program.DeclaredWork = work
	replaces := version.EntryId
	return &ProgramPutArgs{Program: &program, Replaces: &replaces, Source: RecordSourceApprover, Confirmed: true, NoPending: true, overNewest: true, save: HarnessSaveProgram}, nil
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

// A plan that the person's Go approved, until the run settles.
type harnessApprovedWork struct {
	plan *AgentWorkPlan
	// Where the person confirms the write too: gets it once they did, nil where they didn't. Nil where nobody is asked.
	confirmed chan func(ctx context.Context) error
	// ends the question; nil without one
	leave context.CancelFunc
}

// Asks the person beside the run, until they answer, leave or the Harness closes.
func (self *harnessApprovedWork) ask(harness *Harness, keeper harnessProgramWork, programId Id) {
	askCtx, leave := context.WithCancel(context.Background())
	self.confirmed, self.leave = make(chan func(ctx context.Context) error, 1), leave
	harness.beside(func(ctx context.Context) {
		stop := context.AfterFunc(ctx, leave)
		defer stop()
		write, err := keeper.confirmProgramWork(askCtx, programId, self.plan)
		if err != nil {
			harness.log.Warningf("[harness]a program's approved plan is not kept: %v", err)
		}
		self.confirmed <- write
	})
}

// Withdraws a question that is still open, for a plan that is replaced or not kept.
func (self *harnessApprovedWork) end() {
	if self != nil && self.leave != nil {
		self.leave()
	}
}

// Holds the plan the person just approved until the run settles, when the record's write meets none of the run's own. In
// a browser it asks for their presence key now, while they are here. The run goes on meanwhile, since a Go can come from
// another of their devices.
func (self *harnessAgent) approveProgramWork() {
	if self.parent != nil || self.spec.Program == nil {
		return
	}
	plan, _ := self.run.work.deadlinePlan()
	approved := &harnessApprovedWork{plan: programStartingWork(plan)}
	keeper, ok := self.harness.programs.(harnessProgramWork)
	if approved.plan != nil && ok && !self.run.Tainted() && keeper.asksProgramWork() {
		// an earlier plan's question ends first: answered after this one was asked, it would be kept in this one's place
		self.takeAskedWork(nil).end()
		approved.ask(self.harness, keeper, *self.spec.Program)
	}
	self.takeApprovedWork(approved).end()
}

// Puts next, nil for none, in the place of the approved plan, which it answers.
func (self *harnessAgent) takeApprovedWork(next *harnessApprovedWork) *harnessApprovedWork {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	approved := self.approvedWork
	self.approvedWork = next
	return approved
}

// Puts next, nil for none, in the place of the plan that a settled run still asks about, which it answers.
func (self *harnessAgent) takeAskedWork(next *harnessApprovedWork) *harnessApprovedWork {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := self.askedWork
	self.askedWork = next
	return asked
}

// Keeps the run's approved plan with its program. A write that does not land leaves the program as it stood, and the
// person's next Go tries again. Where they have yet to answer, it is written once they did, unless a later Go's plan is
// asked about in its place.
func (self *harnessAgent) keepProgramWork(ctx context.Context) {
	approved := self.takeApprovedWork(nil)
	keeper, ok := self.harness.programs.(harnessProgramWork)
	if approved == nil || approved.plan == nil || !ok || self.run.Tainted() {
		approved.end()
		return
	}
	kept := func(err error) {
		if err != nil {
			self.harness.log.Warningf("[harness]a program's approved plan was not kept: %v", err)
		}
	}
	if approved.confirmed == nil {
		kept(keeper.KeepProgramWork(context.WithoutCancel(ctx), *self.spec.Program, approved.plan))
		return
	}
	self.takeAskedWork(approved)
	self.harness.beside(func(ctx context.Context) {
		defer approved.end()
		select {
		case write := <-approved.confirmed:
			if write != nil {
				kept(write(ctx))
			}
		case <-ctx.Done():
		}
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
