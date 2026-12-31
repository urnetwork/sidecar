//go:build !ios_extension && !sidecar_http

// Reopening the runs a daemon held open (DESIGN-COMPUTE §7.7's resume, §20.7, §24.7; HARN-M11-08): every agent's run
// stays open until somebody closes it (§20.7), so a daemon that stops, or is stopped, leaves runs that were open, and
// at its restart takes each up again, read back from the record, under the same agent and run. It comes back idle: no
// model is called and no tool runs because the daemon started:
//
//	registry  each open run's agent, run, name, model, profile, tools, budget, parent and depth, one record a run in the
//	          Harness's sealed store, written when the agent starts and removed when it closes, but not when the
//	          Harness closes with its host; it holds no item of the run. A failed first vault write can leave its
//	          redacted program definition pending here (QD-2049)
//	files     the run's workspace stays where it is over a stop or a crash, the registry naming its folder, and the run
//	          goes on in it; a fresh one where it is gone (§7.5, harness_workspace_reopen.go)
//	reopen    Harness.Reopen reads each registered run's nodes back (CTXH's SessionReader on a Sidecar), restores its
//	          session tree to the agent, its leaf the last node the run journaled on its path and its system node the
//	          system message in force there, and the run's taint and marks from its run file, which never lose a bit;
//	          the time the daemon was down is the run's downtime gap, never silence (D-HARN-3). A run whose nodes do
//	          not read back stays registered and is refused, so a later reopen can take it, and nothing of it is sent
//	          an older run with unsalted system text records a salt in a new system message patch before it can call
//	claim     a daemon that crashed, or an app its system ended, finds its own session claim still standing, on which nobody
//	          relies any more, and takes the run up at once (owner decision 1275). A run whose claim another device has, or
//	          that can't be read yet, is tried again until it can be had or the session went on there
//	          (harness_session_moved.go). So is one that only can't be read yet: a daemon that starts before the network is
//	          there, or while the store's holder is away, opens its runs once they can be read. What the store refuses to
//	          give waits for the next start, or for the person who returns to the run by its agent's name. One that the
//	          store was told nothing of is read from this device and goes on without asking (harness_untold.go)
//	parent    a launched child's run opens after its parent's: while that one is tried again, so is the child's
//	parked    a call that waits for its person's approval waits on, under the same request (harness_wait_reopen.go)
//	inbox     a reopened agent's messages its runs have not taken wait in its inbox (§20.7's where agents wait row);
//	          taking them is SKILL's delivery into the Harness (AgentsClient.Untaken), which installs through
//	          HarnessSources.Untaken and is called once each agent is open again
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
)

var (
	// A registered run whose nodes do not read back: it stays registered for a later reopen.
	ErrHarnessReopenUnread = errors.New("the run's nodes did not read back, so it is not reopened yet")
	// A registered run whose every node was erased or expired: there is nothing left to go on from.
	errHarnessRunErased = errors.New("the run was erased from the record")
	// The app ended while the run was being closed.
	errHarnessRunClosing = errors.New("the run was being closed")
	// The parent's own run is opened later, and the child's after it.
	errHarnessParentNotOpen = errors.New("the run's parent isn't open yet")
	// Some of it was erased or has expired, and all the rest is here.
	errHarnessRunPartGone = errors.New("a part of the run was erased from the record")
)

// One open run as the registry keeps it.
type harnessOpenRun struct {
	Task string `json:"task,omitempty"`
	// The folder the person started the session in, whose open threads it reads.
	Folder        string `json:"folder,omitempty"`
	PlanFirst     bool   `json:"plan_first,omitempty"`
	SingleAttempt bool   `json:"single_attempt,omitempty"`
	// Person-approved options survive a restart. An imported tool command cannot supply them.
	Mentor string `json:"mentor,omitempty"`
	// The model the person picked in Mentor's place while its plan is at its limit (harness_mentor_limit.go).
	MentorStandIn string `json:"mentor_stand_in,omitempty"`
	// The agent's card switches Mentor. A record without it keeps its pairing until the next run.
	CardMentor              bool           `json:"card_mentor,omitempty"`
	MentorLabelAcknowledged bool           `json:"mentor_label_acknowledged,omitempty"`
	Fallback                string         `json:"fallback,omitempty"`
	Test                    string         `json:"test,omitempty"`
	AgentId                 Id             `json:"agent_id"`
	BillingAgentId          *Id            `json:"billing_agent_id,omitempty"`
	StatusCardId            Id             `json:"status_card_id,omitzero"`
	RunId                   Id             `json:"run_id"`
	Name                    string         `json:"name"`
	Model                   string         `json:"model"`
	Profile                 HarnessProfile `json:"profile"`
	Tools                   []string       `json:"tools,omitempty"`
	Budget                  *HarnessBudget `json:"budget,omitempty"`
	MaxTurnCount            int            `json:"max_turn_count,omitempty"`
	Parent                  *Id            `json:"parent,omitempty"`
	Root                    *Id            `json:"root,omitempty"`
	// See harnessAgent.helperOf and sessionElsewhere.
	HelperOf         *Id  `json:"helper_of,omitempty"`
	SessionElsewhere bool `json:"session_elsewhere,omitempty"`
	Depth            int  `json:"depth,omitempty"`
	// The root run the run's calls share a prefix with where it is another run's, a launched child's root or a
	// continuation's continued run (harness_cache_affinity.go); a record without it reopens on the run's own.
	AffinityRunId *Id `json:"affinity_run_id,omitempty"`
	// The run's program (§29.5), and whether it is a new session's prompt program this Harness drew, whose first
	// version a reopened run's next prompt writes where none stands yet (program_session.go). The second mark goes once
	// that version stands, and the third stays, so the run never becomes a program's (harness_long_run.go).
	Program       *Id                   `json:"program,omitempty"`
	PromptProgram bool                  `json:"prompt_program,omitempty"`
	FiledProgram  bool                  `json:"filed_program,omitempty"`
	PendingPrompt *harnessPendingPrompt `json:"pending_prompt,omitempty"`

	// Slots spent before their reminder messages reach the vault.
	WorkPlanReminderCount int `json:"work_plan_reminder_count,omitempty"`

	// The run's workspace folder by its name alone, since iOS moves what it stands in between starts, and whether it is
	// its parent's (harness_workspace_reopen.go). A record without it reopens with a folder of its own, and one that says
	// harnessWorkspaceLeftEmpty with a new one, of which the agent hears nothing.
	Workspace       string `json:"workspace,omitempty"`
	SharedWorkspace bool   `json:"shared_workspace,omitempty"`

	// A prompt runs, or waits paused for the app to come back (harness_cut_off.go).
	Working bool `json:"working,omitempty"`
	// The agent was stopped and has had no prompt since (harness_cut_off.go). In a record without it, it was not.
	Stopped bool `json:"stopped,omitempty"`

	// The run may write nothing before its person's Go to a plan, nil while it waits for none.
	Planning *harnessOpenPlanning `json:"planning,omitempty"`
}

// The plan a run waits with, as harnessPlanning holds it.
type harnessOpenPlanning struct {
	// The plan's revision as the wait began: only a later one is put to the person.
	Revision uint64 `json:"revision"`
}

// Only the original redacted definition travels through the sealed retry slot. The agent
// fields already in the record have to match, so this never carries entry instructions.
type harnessPendingPrompt struct {
	Text     string `json:"text"`
	Name     string `json:"name"`
	Trusted  bool   `json:"trusted"`
	MemberId Id     `json:"member_id"`
	VaultId  Id     `json:"vault_id"`
}

// Compares a first capture with the immutable fields in the registered run.
func (self *harnessOpenRun) canRetryPrompt(start *ProgramPromptStart) bool {
	entry := start.Entry
	return self.Program != nil && start.ProgramId == *self.Program && start.RunId == self.RunId &&
		start.startingPrompt != "" && entry.Name == self.Name && entry.Instructions == "" &&
		entry.Model == self.Model && entry.Profile == self.Profile && slices.Equal(entry.Tools, self.Tools) &&
		(entry.Budget == nil && self.Budget == nil || entry.Budget != nil && self.Budget != nil && *entry.Budget == *self.Budget)
}

// The registry of open runs: a sealed store's files on a Sidecar, or a test's.
type HarnessOpenRuns interface {
	Put(run *harnessOpenRun) error
	Remove(runId Id) error
	List() ([]*harnessOpenRun, error)
}

// The production registry can spend a reminder before the encrypted session entry has reached the vault.
type harnessWorkPlanReminderStore interface {
	// On failure, returns the count known or presumed durable. Zero when the read could not establish a count.
	spendWorkPlanReminder(runId Id, count int) (int, error)
}

// The production registry clears a run's PromptProgram once the program's first version is recorded, so a reopen
// writes it no more (program_session.go).
type harnessPromptProgramStore interface {
	// The rest of the run's record stays as it stands.
	promptProgramUpdate(runId Id, start *ProgramPromptStart) error
}

// A run's journaled nodes read back: CTXH's SessionReader on a Sidecar, or a test's. Each node's entry, trust and
// sender as the loop journaled them, in the order they were journaled.
type HarnessRunReader interface {
	Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error)
}

// A journal that takes a reopened run's nodes back: the session journal's, whose renders read them.
type harnessJournalReopener interface {
	Reopened(ctx context.Context, runId Id, nodes []*HarnessJournalNode) error
}

// SKILL's delivery of the messages a reopened agent's runs have not taken (§20.7), nil while none installs.
type HarnessUntaken interface {
	Take(ctx context.Context, agent HarnessAgent) error
}

// The registry as a sealed store's files, one a run, named by its id.
type harnessStoreOpenRuns struct {
	store func() (SidecarStore, error)

	stateLock sync.Mutex
}

// The prefix of a run's file name.
const harnessOpenRunPrefix = "run-"

// A run's file name.
func harnessOpenRunName(runId Id) string {
	return harnessOpenRunPrefix + runId.String()
}

// Writes run's record, replacing any before.
func (self *harnessStoreOpenRuns) Put(run *harnessOpenRun) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, err = self.putWithLock(store, run)
	return err
}

// Reports whether a failed write may have reached the sealed store.
func (self *harnessStoreOpenRuns) putWithLock(store SidecarStore, run *harnessOpenRun) (bool, error) {
	encoded, err := json.Marshal(run)
	if err != nil {
		return false, err
	}
	writer, err := store.Create(harnessOpenRunName(run.RunId))
	if err != nil {
		return false, err
	}
	if _, err := writer.Write(encoded); err != nil {
		writer.Close()
		return false, err
	}
	if err := writer.Commit(); err != nil {
		writer.Close()
		return true, err
	}
	return true, writer.Close()
}

// Reserves a reminder in the sealed registry and returns the count to honor on commit errors.
func (self *harnessStoreOpenRuns) spendWorkPlanReminder(runId Id, count int) (int, error) {
	store, err := self.store()
	if err != nil {
		return 0, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name := harnessOpenRunName(runId)
	run, err := readHarnessOpenRun(store, name)
	if err != nil {
		return 0, err
	}
	if run.RunId != runId {
		return 0, fmt.Errorf("%w: the work plan reminder's run changed", ErrHarnessRunInvalid)
	}
	previous := run.WorkPlanReminderCount
	if count <= previous {
		return previous, fmt.Errorf("%w: the work plan reminder was already reserved", ErrHarnessRunInvalid)
	}

	run.WorkPlanReminderCount = count
	commitAttempted, err := self.putWithLock(store, run)
	if err == nil {
		return count, nil
	}
	if !commitAttempted {
		return previous, err
	}
	if saved, readErr := readHarnessOpenRun(store, name); readErr == nil && saved.RunId == runId {
		return max(previous, saved.WorkPlanReminderCount), err
	}
	// A commit was attempted and cannot be checked. Treat the slot as spent without sending the reminder.
	return count, err
}

// Saves or clears a pending program under the registry's lock so a reminder spent meanwhile stays spent. A
// record without the mark is left unwritten; one that is gone, its run closed, is an error the caller only logs.
func (self *harnessStoreOpenRuns) promptProgramUpdate(runId Id, start *ProgramPromptStart) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := readHarnessOpenRun(store, harnessOpenRunName(runId))
	if err != nil {
		return err
	}
	if run.RunId != runId {
		return fmt.Errorf("%w: the prompt program's run changed", ErrHarnessRunInvalid)
	}
	if !run.PromptProgram {
		return nil
	}
	if start != nil && run.canRetryPrompt(start) {
		run.PendingPrompt = &harnessPendingPrompt{Text: start.startingPrompt, Name: start.Name, Trusted: start.Trusted,
			MemberId: start.scope.memberId, VaultId: start.scope.vaultId}
	} else {
		run.PromptProgram = false
		run.PendingPrompt = nil
	}
	_, err = self.putWithLock(store, run)
	return err
}

// Names the folder run runId goes on in, under the registry's lock so nothing else in the record moves.
func (self *harnessStoreOpenRuns) workspaceUpdate(runId Id, name string) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := readHarnessOpenRun(store, harnessOpenRunName(runId))
	if err != nil {
		return err
	}
	if run.RunId != runId {
		return fmt.Errorf("%w: the workspace's run changed", ErrHarnessRunInvalid)
	}
	run.Workspace = name
	_, err = self.putWithLock(store, run)
	return err
}

// The folders the registered runs name: an error where any record doesn't read, since a folder it names would look
// like nobody's.
func (self *harnessStoreOpenRuns) workspaceNames() (map[string]bool, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries, err := store.List(harnessOpenRunPrefix)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, listed := range entries {
		run, err := readHarnessOpenRun(store, listed.Name)
		if err != nil {
			return nil, err
		}
		if harnessWorkspaceFolderName(run.Workspace) {
			names[run.Workspace] = true
		}
	}
	return names, nil
}

// Keeps the card that the run's agent got after it began, and the name that goes with it.
func (self *harnessStoreOpenRuns) cardUpdate(runId Id, card harnessAgentCard) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := readHarnessOpenRun(store, harnessOpenRunName(runId))
	if err != nil {
		return err
	}
	if run.RunId != runId {
		return fmt.Errorf("%w: the open run changed", ErrHarnessRunInvalid)
	}
	run.Name, run.StatusCardId, run.BillingAgentId = card.name, card.cardId, card.billingAgentId
	_, err = self.putWithLock(store, run)
	return err
}

// Keeps the pairing the person last chose, so a reopened run consults no mentor that was turned off.
func (self *harnessStoreOpenRuns) mentorUpdate(runId Id, mentor string, standIn string, acknowledged bool) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := readHarnessOpenRun(store, harnessOpenRunName(runId))
	if err != nil {
		return err
	}
	if run.RunId != runId {
		return fmt.Errorf("%w: the open run changed", ErrHarnessRunInvalid)
	}
	run.Mentor, run.MentorStandIn, run.MentorLabelAcknowledged = mentor, standIn, acknowledged && mentor != ""
	_, err = self.putWithLock(store, run)
	return err
}

// Keeps whether the run waits for its person's Go, so a reopened run writes nothing ahead of it. A run with no record is
// never reopened, so it has nothing to keep.
func (self *harnessStoreOpenRuns) planningUpdate(runId Id, planning *harnessOpenPlanning) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := readHarnessOpenRun(store, harnessOpenRunName(runId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	if run.RunId != runId {
		return fmt.Errorf("%w: the open run changed", ErrHarnessRunInvalid)
	}
	if held := run.Planning; held == planning || held != nil && planning != nil && *held == *planning {
		return nil
	}
	run.Planning = planning
	_, err = self.putWithLock(store, run)
	return err
}

// Reads and authenticates the complete sealed record before decoding it.
func readHarnessOpenRun(store SidecarStore, name string) (*harnessOpenRun, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	run := &harnessOpenRun{}
	if err := json.Unmarshal(encoded, run); err != nil {
		return nil, err
	}
	return run, nil
}

// Removes a closed run's record; a record that is not there removes nothing.
func (self *harnessStoreOpenRuns) Remove(runId Id) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return store.Remove(harnessOpenRunName(runId))
}

// Every record, in the store's order; one that does not read is left out.
func (self *harnessStoreOpenRuns) List() ([]*harnessOpenRun, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries, err := store.List(harnessOpenRunPrefix)
	if err != nil {
		return nil, err
	}
	runs := []*harnessOpenRun{}
	for _, listed := range entries {
		if run, err := readHarnessOpenRun(store, listed.Name); err == nil && run.RunId != (Id{}) {
			runs = append(runs, run)
		}
	}
	return runs, nil
}

// The names of the runs that are registered as open: each open agent's, and each that a restart takes up again later.
func (self *Harness) openRunNames() map[string]bool {
	names := map[string]bool{}
	if self.openRuns == nil {
		return names
	}
	runs, err := self.openRuns.List()
	if err != nil {
		self.log.Warningf("[harness]the open runs' names were not read: %v", err)
	}
	for _, run := range runs {
		names[run.Name] = true
	}
	return names
}

// Registers agent's run as open, where a registry is wired; a registry that does not write is logged, the run going on
// with a later reopen unable to take it.
func (self *Harness) openRunStarted(agent *harnessAgent) {
	if agent.spec.attemptDir != "" || agent.spec.itemDir != "" || agent.carries != nil {
		// what works on another device ends with its link, so there is nothing to take up again
		return
	}
	if self.openRuns == nil {
		return
	}
	mentor, standIn := agent.recordedMentor()
	run := &harnessOpenRun{AgentId: agent.id, Task: agent.spec.Task, Folder: agent.spec.Folder, PlanFirst: agent.spec.PlanFirst, SingleAttempt: agent.spec.SingleAttempt, StatusCardId: agent.cardId(), RunId: agent.run.Id(), Name: agent.cardName(), Model: agent.currentModel(),
		Mentor: mentor, MentorStandIn: standIn, CardMentor: agent.cardMentor, MentorLabelAcknowledged: agent.spec.MentorLabelAcknowledged && mentor != "", Fallback: agent.spec.Fallback, Test: agent.spec.Test,
		Profile: agent.profile, Tools: slices.Clone(agent.spec.Tools), Budget: agent.spec.Budget, MaxTurnCount: agent.spec.MaxTurnCount,
		Depth: agent.depth, BillingAgentId: agent.run.billedAgentId(), Program: harnessProgramCopy(agent.spec.Program),
		PromptProgram: agent.promptProgram != nil, FiledProgram: agent.filedProgram, Workspace: agent.workspace.folderName(),
		SharedWorkspace: agent.parent != nil && agent.workspaceRef == agent.parent.workspaceRef}
	if agent.parent != nil {
		parentId := agent.parent.id
		run.Parent = &parentId
		rootId := agent.treeId()
		run.Root = &rootId
	}
	if helperOf := agent.helperOf; helperOf != (Id{}) {
		run.HelperOf = &helperOf
	}
	run.SessionElsewhere = agent.sessionElsewhere
	if affinityRunId := agent.run.AffinityRunId(); affinityRunId != agent.run.Id() {
		run.AffinityRunId = &affinityRunId
	}
	if err := self.openRuns.Put(run); err != nil {
		self.log.Warningf("[harness]an open run was not registered: %v", err)
		return
	}
	agent.workspaceRecorded.Store(run.Workspace != "")
}

// Records the sealed retry before the first vault write. Clear the mark once the version stands.
func (self *Harness) openRunPromptUpdate(agent *harnessAgent, start *ProgramPromptStart) {
	store, ok := self.openRuns.(harnessPromptProgramStore)
	if !ok {
		return
	}
	if err := store.promptProgramUpdate(agent.run.Id(), start); err != nil {
		self.log.Warningf("[harness]an open run's prompt program mark could not be updated")
	}
}

// Records the switch on the agent's card with its open run.
func (self *Harness) openRunMentorUpdate(agent *harnessAgent) {
	store, ok := self.openRuns.(interface {
		mentorUpdate(runId Id, mentor string, standIn string, acknowledged bool) error
	})
	if !ok {
		return
	}
	mentor, standIn := agent.recordedMentor()
	if err := store.mentorUpdate(agent.run.Id(), mentor, standIn, agent.spec.MentorLabelAcknowledged); err != nil {
		self.log.Warningf("[harness]an open run's mentor was not updated: %v", err)
	}
}

// Records with agent's open run the plan it waits with for its person's Go, nil for none.
func (self *Harness) openRunPlanningUpdate(agent *harnessAgent, planning *harnessOpenPlanning) error {
	if agent.spec.attemptDir != "" || agent.spec.itemDir != "" {
		return nil
	}
	store, ok := self.openRuns.(interface {
		planningUpdate(runId Id, planning *harnessOpenPlanning) error
	})
	if !ok {
		return nil
	}
	return store.planningUpdate(agent.run.Id(), planning)
}

// Removes from the registry the run of an agent its person, its parent or its schedule closed.
func (self *Harness) openRunClosed(agent *harnessAgent) {
	agent.lease.forgetUntold()
	if self.openRuns == nil {
		return
	}
	if err := self.openRuns.Remove(agent.run.Id()); err != nil {
		self.log.Warningf("[harness]a closed run was not removed from the registry: %v", err)
	}
}

// Takes up each run the registry holds that this Harness has not open, as the file header says: the agents it reopened,
// and the first error among those it could not, which stay registered.
func (self *Harness) Reopen(ctx context.Context) ([]HarnessAgent, error) {
	if self.openRuns == nil || self.runReader == nil {
		return nil, nil
	}
	defer self.sweepWorkspaces(ctx)
	runs, err := self.openRuns.List()
	if err != nil {
		return nil, err
	}
	if self.leftNetwork() {
		// nothing of a network this device left goes on here
		for _, run := range runs {
			err = errors.Join(err, self.openRuns.Remove(run.RunId))
		}
		return nil, err
	}
	// a parent before the children that share its workspace
	slices.SortStableFunc(runs, func(a *harnessOpenRun, b *harnessOpenRun) int { return cmp.Compare(a.Depth, b.Depth) })
	reopened := []HarnessAgent{}
	var firstErr error
	self.runsWait(runs)
	for _, run := range runs {
		agent, err := self.reopenOnce(ctx, run)
		if err != nil {
			switch {
			case harnessClaimWaits(err):
				// it opens once the claim can be had, as after a start behind a sign-in page
				self.log.Infof("[harness]a run is reopened once its session's claim can be had")
			case harnessReopensLater(err):
				// as before the network is there, or behind its parent's run
				self.log.Infof("[harness]a run is reopened once it can be read")
			default:
				self.log.Warningf("[harness]a run was not reopened")
			}
			if harnessReopensLater(err) {
				self.followLost(run.RunId)
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if agent != nil {
			reopened = append(reopened, agent)
		}
	}
	for _, agent := range reopened {
		self.takeUntaken(ctx, agent.(*harnessAgent))
	}
	return reopened, firstErr
}

// One run reopened under its agent and run: its nodes read back and restored, its downtime counted.
func (self *Harness) reopen(ctx context.Context, open *harnessOpenRun) (*harnessAgent, error) {
	// Own the saved ceiling before the reader or startup callbacks run.
	toolCeiling := slices.Clone(open.Tools)
	if self.skill == nil {
		return nil, ErrHarnessSkillUnavailable
	}
	if self.journal == nil {
		return nil, ErrHarnessJournalUnavailable
	}
	// Only the original daemon reaches here through its sealed registry.
	// Acquiring a lease by itself never restores a run.
	isOwn := false
	if self.profile() != HarnessProfileEnclave && self.runs != nil {
		// a scheduled run needs its claim proved at each step, and so does one that isn't known to be the person's own
		file, err := self.runs.Get(open.RunId)
		isOwn = err == nil && file != nil && !file.Scheduled
	}
	// read first: once its claim is asked for, a part of the run may be on its way
	untold, err := self.untoldRun(ctx, open, isOwn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	var lease *harnessSessionLease
	if untold != nil {
		lease, err = self.sessionClaims.resumeUntold(ctx, open.RunId)
	} else {
		lease, err = self.sessionClaims.resume(ctx, open.RunId, isOwn)
	}
	if err != nil {
		return nil, err
	}
	self.askSent(lease)
	published := false
	defer func() {
		if !published {
			self.forgetRun(open.RunId)
			lease.release()
		}
	}()
	if self.workspaceGoing(open) {
		// the sweep after this finishes with its folder
		return nil, errHarnessRunClosing
	}
	var nodes []*HarnessJournalNode
	var recorded *harnessRecordedRun
	if untold != nil {
		nodes, recorded = untold.nodes, untold.recorded
	} else if nodes, recorded, err = self.recordedRun(ctx, open.RunId); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	hadUserPrompt := false
	keyNodes := map[string]*HarnessJournalNode{}
	order := []string{}
	for _, node := range nodes {
		if node == nil || node.Entry == nil {
			continue
		}
		if _, err := harnessRecordedBlocks(node.Entry.Message()); err != nil {
			return nil, err
		}
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleUser {
			hadUserPrompt = true
		}
		keyNodes[node.Entry.Id()] = node
		order = append(order, node.Entry.Id())
	}
	// the leaf: the last node the run journaled that is no failed call's output beside the path
	leafKey := ""
	leafSequence := uint64(0)
	for i := len(order) - 1; 0 <= i; i-- {
		node := keyNodes[order[i]]
		if leafKey != "" && node.recordSequence <= leafSequence {
			continue
		}
		entry := node.Entry
		if link := entry.Link(); link != nil && link.To == HarnessPiLinkChild {
			// a step that moved names its new child beside a turn whose node may be older (harness_host_move.go), and a
			// link holds nothing of the context
			continue
		}
		if harnessQuestionStoppedEntry(entry) || harnessHumanInputEntry(entry) || harnessParkedEntry(entry) || harnessRefusalRecorded(entry) || entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessReaderMarker ||
			harnessIsMarkEntry(entry) {
			continue
		}
		if harnessIsCompactionBranch(entry, func() *HarnessPiEntry {
			parentKey, _ := entry.ParentId()
			if parent := keyNodes[parentKey]; parent != nil {
				return parent.Entry
			}
			return nil
		}) {
			continue
		}
		if message := entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant &&
			(message.StopReason() == HarnessPiStopError || message.StopReason() == HarnessPiStopAborted) {
			continue
		}
		leafKey = order[i]
		leafSequence = node.recordSequence
		if leafSequence == 0 {
			// Readers without a signed sequence supply journal order.
			break
		}
	}
	path := []*HarnessJournalNode{}
	for key := leafKey; key != ""; {
		node, ok := keyNodes[key]
		if !ok {
			// a parent this run did not journal: a continuation's root, whose context the continued run holds
			break
		}
		path = append(path, node)
		key, _ = node.Entry.ParentId()
	}
	slices.Reverse(path)
	// a context_edit branch whose last entry did not journal is not taken (harness_context_edit.go)
	path = harnessCompleteContextEditPath(path, keyNodes)
	path = harnessCompleteStrengthPath(path)
	path = harnessCompleteToolsLoadPath(path)
	if 0 < len(path) {
		leafKey = path[len(path)-1].Entry.Id()
	} else {
		leafKey = ""
	}
	systemKey := ""
	firstSaltKey := ""
	var recordedSkill string
	var trustedSalt bool
	for _, node := range path {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleSystem {
			systemKey = node.Entry.Id()
			if text, ok := harnessSystemSkillText(message); ok {
				recordedSkill = text
				line, _ := InferCacheSaltCut(text)
				trustedSalt = line != "" && !node.Untrusted
				if trustedSalt && firstSaltKey == "" {
					firstSaltKey = systemKey
				}
			}
		}
	}
	if leafKey == "" || systemKey == "" {
		return nil, fmt.Errorf("%w: no system message on the run's path", ErrHarnessReopenUnread)
	}
	// a record naming no profile predates the enclave profile, so it is local; an agent of the profile this Harness
	// does not serve stays closed (harness_container.go)
	profile := open.Profile
	if profile == "" {
		profile = HarnessProfileLocal
	}
	if _, err := self.agentProfile(profile); err != nil {
		return nil, err
	}
	skillText, err := self.skill.Text(profile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	// the run's own record names its model and strength independent of policy refreshes
	model := harnessRecordedModel(path, open.Model)
	resolution, err := self.modelEntry(ctx, model)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessReopenUnread, err)
	}
	strength := harnessRecordedStrength(path)
	controls, err := harnessRecordedSettings(path)
	if err != nil {
		return nil, err
	}
	toolSet, err := newHarnessStrengthToolSet(self.settings.localFor(resolution.Entry).parallelFor(controls), self.tools, strength, controls.TypedTools.enabled(false), profile, toolCeiling, skillText, harnessToolBudget(self.settings, resolution.Entry))
	if err != nil {
		return nil, err
	}
	toolSet.editFormat(resolution.Entry.Amplifiers.EditFormat)
	strengthPatchAt, strengthSections := harnessStrengthPatches(path, keyNodes)
	// the tools the run's system messages declared, and of them the ones its ceiling names: a launched child's head may
	// list its parent's tools past its own (harness_cache_affinity.go), which its set never takes up
	allDeclared := harnessDeclaredToolSet(self.tools, profile, path)
	declared := allDeclared
	if 0 < len(toolCeiling) {
		declared = allDeclared.within(toolCeiling)
	}
	if 0 <= strengthPatchAt {
		// a run that changed strength keeps declaring every tool it declared within its ceiling
		toolSet = toolSet.union(declared)
	}
	// the tools tools_load declared, rebuilt from the registry under the ceiling, never taken from the record's names
	toolsLoad := harnessReopenedToolsLoad(path)
	toolsLoadAt := harnessToolsLoadPatchAt(path)
	toolSet = self.reopenedToolsLoad(ctx, profile, toolCeiling, toolSet, toolsLoad)
	toolSet.localText(self.settings, resolution.Entry)
	spec := &HarnessAgentSpec{Name: open.Name, Task: open.Task, Folder: open.Folder, PlanFirst: open.PlanFirst, SingleAttempt: open.SingleAttempt, Mentor: open.Mentor, MentorLabelAcknowledged: open.MentorLabelAcknowledged, Fallback: open.Fallback, Test: open.Test, Model: resolution.Name, Profile: profile, Tools: toolCeiling, Parent: open.Parent,
		Budget: open.Budget, MaxTurnCount: open.MaxTurnCount, Program: harnessProgramCopy(open.Program)}
	if spec.Mentor != "" {
		if err := self.addMentorTool(resolution, toolSet, skillText); err != nil {
			return nil, err
		}
	}
	runArgs := &HarnessRunArgs{harness: self, lease: lease, RunId: open.RunId, AgentId: open.AgentId, Program: open.Program, AgentName: open.Name, Runs: self.runs, Gate: self.gate,
		Approvals: self.approvals, AutoVerdicts: self.autoVerdicts, Emit: self.Emit, billingAgentId: open.BillingAgentId}
	if open.AffinityRunId != nil {
		runArgs.AffinityRunId = *open.AffinityRunId
	}
	run, err := NewHarnessRun(ctx, runArgs)
	if err != nil {
		return nil, err
	}
	// a context_edit branch's copies report no work, usage or turn of their own
	originals := harnessWithoutContextEditCopies(nodes)
	run.readerTargets.restore(originals, self.settings.ReaderTargetCount)
	run.openActs.restore(open.RunId, originals)
	run.paidSearches.add(harnessLostSearches(open.RunId, originals))
	if _, err := run.replayWork(ctx, originals, 0, self.workSettings()); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A pruned or redacted report cannot establish a plan. The ordinary run
		// can still reopen from the context the record holds.
		self.log.Warningf("[harness]a reopened run's work history is incomplete")
		run.work = agentWorkRun{}
	}
	if adder, ok := self.runs.(interface {
		AddGap(ctx context.Context, runId Id, code string) error
	}); ok {
		// the daemon was down: the run's downtime, never silence
		if err := adder.AddGap(ctx, open.RunId, RecordCoverageGapDowntime); err != nil {
			self.log.Warningf("[harness]a reopened run's downtime was not counted: %v", err)
		}
	}
	workspace, err := self.reopenWorkspace(ctx, open)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !published {
			workspace.abandon()
		}
	}()
	maxTurns := spec.MaxTurnCount
	if maxTurns == 0 {
		maxTurns = self.settings.MaxTurnCount
	}
	self.reopenCard(open, lease, resolution.Name)
	lifeCtx, lifeCancel := lease.lifetime()
	agent := &harnessAgent{
		lease:        lease,
		harness:      self,
		id:           open.AgentId,
		statusCardId: open.StatusCardId,
		cardMentor:   open.CardMentor,
		mentor:       harnessMentor{standIn: open.MentorStandIn},
		name:         open.Name,
		spec:         spec,
		profile:      profile,
		run:          run,
		workspace:    workspace.ref.workspace, workspaceRef: workspace.ref,
		workspaceNote: workspace.note,
		toolSet:       toolSet,
		subscribers:   newHarnessSubscribers(self.settings, self.log),
		maxTurns:      maxTurns,
		lifeCtx:       lifeCtx,
		lifeCancel:    lifeCancel,
		model:         resolution.Name,
		strength:      strength,
		spends:        harnessRunBudgetBinds(resolution.Entry),
		controls:      controls,
		personal:      harnessRecordedPersonal(path),
		summaryFacts:  harnessSummaryFacts{count: self.skillSettings.SummaryFactCount},
		idle:          make(chan struct{}),
		depth:         max(open.Depth, 1),
		systemNodeId:  systemKey,
		leafNodeId:    leafKey,
		meter:         harnessRestoreMeter(originals),
		written:       harnessWritten{reopened: true},
		filedProgram:  open.FiledProgram || open.PromptProgram,

		strengthPatchSections: strengthSections,
		toolsLoad:             toolsLoad,

		// one that was being stopped as the process ended was not cut off
		cutOff:  open.Working && !open.Stopped,
		stopped: open.Stopped,
	}
	agent.onDevice = resolution.Entry.Kind == InferCatalogKindLocal
	if !workspace.shared {
		agent.workspaceRef.finish = agent.closeThreadWorkspace
		agent.nameWorkspace()
	}
	agent.mentor.consults, agent.mentor.chargeNanoUsd = harnessRestoreConsults(originals)
	run.counts.restore(agent.meter.counts)
	if open.Planning != nil {
		agent.planning = harnessPlanning{required: true, revision: open.Planning.Revision}
	}
	// the head's tools past the set, which a change in strength never declares again
	for _, name := range allDeclared.names {
		if _, _, held := toolSet.tool(name); !held {
			agent.headExtra = append(agent.headExtra, name)
		}
	}
	if trustedSalt {
		agent.saltLine, _ = InferCacheSaltCut(recordedSkill)
	}
	close(agent.idle)
	if open.Program != nil && open.PromptProgram && self.programs != nil {
		if pending := open.PendingPrompt; pending != nil {
			// No model alias, system patch, mode change or later prompt can redefine this entry.
			entry := HarnessAgentSpec{Name: open.Name, Model: open.Model, Profile: open.Profile,
				Tools: slices.Clone(open.Tools), Budget: open.Budget}
			start := &ProgramPromptStart{ProgramId: *open.Program, RunId: open.RunId, Entry: entry,
				Name: pending.Name, Trusted: pending.Trusted, startingPrompt: pending.Text,
				scope: programVaultScope{memberId: pending.MemberId, vaultId: pending.VaultId}}
			if open.canRetryPrompt(start) {
				agent.promptProgram = &harnessPromptProgram{start: start}
			}
		} else if !hadUserPrompt {
			agent.promptProgram = &harnessPromptProgram{}
		}
	}
	if open.Parent != nil {
		if agent.parent, _ = self.agentOf(*open.Parent); agent.parent != nil {
			run.counts.parent = agent.parent.run.runCounts()
		}
		agent.rootId = *open.Parent
		if open.Root != nil {
			agent.rootId = *open.Root
		}
	}
	if open.HelperOf != nil {
		agent.helperOf = *open.HelperOf
	}
	agent.sessionElsewhere = open.SessionElsewhere
	if err := agent.restoreDeadline(originals); err != nil {
		lifeCancel()
		return nil, err
	}
	for _, node := range originals {
		if node == nil || node.RunId != open.RunId || node.AgentId != open.AgentId {
			continue
		}
		if node.Entry != nil {
			agent.restoreGuests(node.Entry.Message())
		}
		if !node.Untrusted && !node.untrustedAccounting {
			agent.rememberPerson(node.Entry)
		}
	}
	if err := self.questions.restore(ctx, agent, path, nodes); err != nil {
		lifeCancel()
		return nil, fmt.Errorf("%w: the questions did not read: %w", ErrHarnessReopenUnread, err)
	}
	self.parked.restore(ctx, agent, originals)
	agent.restoreWorkPlanReminder(path, open.WorkPlanReminderCount)
	agent.summaryFacts.restore(originals, open.RunId)
	systemSeen := false
	saltSeen := false
	for i, node := range path {
		if sessionHarnessIsSystem(node.Entry) {
			systemSeen = true
			saltSeen = saltSeen || (trustedSalt && node.Entry.Id() == firstSaltKey)
			continue
		}
		if systemSeen {
			if !saltSeen {
				agent.reopenedSaltedSkill = recordedSkill
			}
			agent.contextNodes = append(agent.contextNodes, &harnessContextNode{
				entry: node.Entry, tokens: agent.entryTokens(node.Entry), needsCacheSaltPatch: !saltSeen,
				needsStrengthPatch: i < strengthPatchAt, needsToolsLoadPatch: i < toolsLoadAt,
			})
		}
	}
	if reopener, ok := self.journal.(harnessJournalReopener); ok {
		// the journal takes the run's nodes back, so the reopened run's next call renders from them
		if err := reopener.Reopened(self.questions.reopenContext(ctx, agent, keyNodes), open.RunId, nodes); err != nil {
			lifeCancel()
			return nil, err
		}
	}
	if resumer, ok := self.journal.(harnessRunResumer); ok {
		resumer.resumed(open.RunId, open.AgentId, model, originals, recorded)
	}
	if !trustedSalt {
		if err := agent.journalReopenedSalt(ctx, recordedSkill); err != nil {
			lifeCancel()
			return nil, err
		}
	}
	agent.answerCutCalls(ctx, path)
	restoredWork := run.work.revision != 0
	if restoredWork {
		agent.restoreWorkProgress()
	}
	if len(agent.reopenedQuestions) != 0 || len(agent.reopenedParks) != 0 {
		// The caller may close the agent as soon as it becomes visible.
		agent.parkedWorkers.Add(1)
		defer agent.parkedWorkers.Done()
	}
	if err := workspace.register(self, open); err != nil {
		lifeCancel()
		return nil, err
	}
	if err := self.publishClaimedAgent(ctx, agent, nil); err != nil {
		lifeCancel()
		return nil, err
	}
	published = true
	agent.closeOnLeaseLoss()
	agent.writeLateCard()
	// kept up again from here, so that nobody reads an open agent as offline, or a stopped one as idle
	agent.noteIdle()
	if restoredWork {
		agent.workChanged()
	}
	agent.onceSessionAsked(ctx, func(ctx context.Context) {
		if agent.paused != nil {
			if agent.wasStopped() {
				// the process ended before the stop reached the question that it waits on
				agent.stop(false)
			} else if err := agent.Resume(ctx); err != nil {
				self.log.Warningf("[harness]a reopened question could not resume: %v", err)
			}
		}
		self.questions.reopenReceipts(agent)
		self.parked.reopen(agent)
	})
	self.listenSupport()
	return agent, nil
}

// Adds the run's salt without altering its earlier system messages or their call contexts.
func (self *harnessAgent) journalReopenedSalt(ctx context.Context, recordedSkill string) error {
	line, err := NewInferCacheSalt(nil)
	if err != nil {
		return err
	}
	self.reopenedSaltedSkill = inferCacheSaltText(line, recordedSkill)
	self.saltLine = line
	entry := self.newCacheSaltPatch(self.leafNodeId)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		return err
	}
	self.systemNodeId = entry.Id()
	return nil
}

// The patch that brings a reopened run's salt onto a journal branch.
func (self *harnessAgent) newCacheSaltPatch(parentId string) *HarnessPiEntry {
	now := self.harness.clock.Now()
	sections := []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: self.reopenedSaltedSkill}}
	message := NewHarnessPiSystemMessage(sections, nil, now.UnixMilli())
	return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentId, now, message)
}

// Keeps only the path before a change in strength whose last system entry did not reach the journal.
func harnessCompleteStrengthPath(path []*HarnessJournalNode) []*HarnessJournalNode {
	for i, node := range path {
		tailId, transition := harnessStrengthTransitionTail(node.Entry)
		if !transition {
			continue
		}
		if tailId == "" || i+1 >= len(path) || path[i+1].Entry.Type() != HarnessPiEntryModelChange {
			return path[:i]
		}
		complete := false
		for _, patch := range path[i+2:] {
			if !sessionHarnessIsSystem(patch.Entry) {
				break
			}
			if patch.Entry.Id() == tailId {
				complete = true
				break
			}
		}
		if !complete {
			return path[:i]
		}
	}
	return path
}

// Where on path the run's newest strength change gave its system message, -1 for none, and the sections its strength changes
// gave, merged: a system message whose parent is a model_change is a change in strength's (harness_strength_dispatch.go).
func harnessStrengthPatches(path []*HarnessJournalNode, keyNodes map[string]*HarnessJournalNode) (int, []*HarnessPiSection) {
	at := -1
	var sections []*HarnessPiSection
	for i, node := range path {
		if i == 0 || !sessionHarnessIsSystem(node.Entry) {
			continue
		}
		parentKey, _ := node.Entry.ParentId()
		parent := keyNodes[parentKey]
		if parent == nil || parent.Entry.Type() != HarnessPiEntryModelChange {
			continue
		}
		patch, ok := harnessPiSystemSections(node.Entry.Message())
		if !ok {
			continue
		}
		at = i
		sections = harnessMergeSections(sections, patch)
	}
	return at, sections
}

// A system message's sections in the order it wrote them, so a patch rebuilt from the record lays them out as the
// run did; false where it holds none or one is not text.
func harnessPiSystemSections(message *HarnessPiMessage) ([]*HarnessPiSection, bool) {
	written := harnessPiObject{}
	if message == nil || !message.object.decode("sections", &written) {
		return nil, false
	}
	sections := make([]*HarnessPiSection, 0, len(written))
	for _, field := range written {
		text := ""
		if json.Unmarshal(field.value, &text) != nil {
			return nil, false
		}
		sections = append(sections, &HarnessPiSection{Name: field.name, Text: text})
	}
	return sections, true
}

// The tools path's system messages declare that profile serves and none takes back, in the order they were declared.
func harnessDeclaredToolSet(registry *HarnessToolRegistry, profile HarnessProfile, path []*HarnessJournalNode) *harnessToolSet {
	set := &harnessToolSet{}
	for _, node := range path {
		if !sessionHarnessIsSystem(node.Entry) {
			continue
		}
		if removed := node.Entry.Message().toolsRemoved(); 0 < len(removed) {
			kept := &harnessToolSet{}
			for i, name := range set.names {
				if !slices.Contains(removed, name) {
					kept.add(name, set.tools[i], set.specs[i])
				}
			}
			set = kept
		}
		declared := []*HarnessPiTool{}
		if !node.Entry.Message().object.decode("toolsAdded", &declared) {
			continue
		}
		for _, tool := range declared {
			if tool == nil {
				continue
			}
			if registered, spec, ok := registry.Tool(tool.Name, profile); ok {
				set.add(tool.Name, registered, spec)
			}
		}
	}
	return set
}
