//go:build !ios_extension && !sidecar_http

// What the person is shown before a skill is practiced (DESIGN-COMPUTE §60.5): how many tasks there are, how many a model
// would draft, which model, and what the drafting and the later measuring may cost. No model has read anything by then.
package sidecar

import (
	"context"
	"fmt"
	"math"
)

// What the enclave's reader found for a skill's practice, in one repository at one commit.
type ProgramTemplatePracticeOffer struct {
	Skill string
	// Merged changes that could be tasks. The run proves each before it asks for money.
	MinedCount int
	// One measured run's estimated cost, and the most that one task's drafting costs: its asking session and two tries to
	// solve it.
	RunNanoUsd  uint64
	TaskNanoUsd uint64
}

// The reader's side of it, beside the quote for a drafting model.
type programTemplatePracticeProvider interface {
	// The skill as the offer's repository has it at the offer's base commit, with tasks drafted by model.
	TemplatePractice(ctx context.Context, owner ProgramTemplateOwner, repository, base, task, skill, model string) (ProgramTemplatePracticeOffer, error)
}

// The sessions one drafted task may take: one asks and two solve.
const templatePracticeSessionCount = 3

// The part of a preview that practicing adds. It is under the preview's digest, so an install is of these figures.
type ProgramTemplatePracticePreview struct {
	Skill string `json:"skill"`
	// Its SKILL.md in the repository, "" where there is none.
	Path string `json:"path,omitempty"`
	// Why it can't be practiced, "" where it can.
	Reason string `json:"reason,omitempty"`
	Mined  int    `json:"mined"`
	Own    int    `json:"own"`
	// Files among the person's tasks that aren't one, and where the tasks go.
	UnreadTasks []string `json:"unread_tasks,omitempty"`
	TasksPath   string   `json:"tasks_path"`
	Needed      int      `json:"needed"`
	// Tasks a model would draft, 0 where there are enough, its sessions at most, and what they cost at most.
	Drafts       int    `json:"drafts"`
	Sessions     int    `json:"sessions"`
	DraftNanoUsd uint64 `json:"draft_nano_usd"`
	// The measuring that follows once the tasks are merged, on at least this many of them.
	MeasuredOn int    `json:"measured_on"`
	Runs       int    `json:"runs"`
	RunNanoUsd uint64 `json:"run_nano_usd"`
	// The run's budget where one of the two is over it: a run asks once before it goes past.
	AsksOverNanoUsd uint64 `json:"asks_over_nano_usd,omitempty"`
}

// Whether a template can practice a skill: the eval suite alone, with a model to draft with, and never while it teaches a
// library.
func templatePracticeChoiceFits(template, skill, library, model string) bool {
	return skill == "" || template == "evals" && library == "" && model != "" && importSkillName(skill) && len(skill) <= templateSkillCharCount
}

// How many tasks a drafting asks for where have are there, 0 where they are enough. A few are asked for beside those that
// are missing, since a task may fall at a gate.
func (self *ProgramSettings) practiceDrafts(have int) int {
	if self.EvalTeachTaskCount <= have {
		return 0
	}
	return self.EvalTeachTaskCount - have + self.templateEval().PracticeSpareTaskCount
}

// The plan's figures for a skill, from the reader's offer and the repository's own files.
func (self *ProgramStanding) previewPractice(snapshot *ProgramTemplateRepository, skill, model string, budget uint64) (*ProgramTemplatePracticePreview, error) {
	if skill == "" {
		return nil, nil
	}
	if snapshot == nil || snapshot.PracticeOffer == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	practice := &ProgramTemplatePracticePreview{Skill: skill, Needed: self.program.EvalTeachTaskCount, TasksPath: templateOwnTasksPath}
	found, reason := newTemplatePracticeSkill(snapshot.Files, skill, self.program.EvalDraftByteCount)
	if practice.Reason = reason; reason != "" {
		return practice, nil
	}
	practice.Path = found.path
	offer, err := snapshot.PracticeOffer(skill, model)
	if err != nil {
		return nil, err
	}
	if offer.Skill != skill || offer.MinedCount < 0 || offer.RunNanoUsd == 0 || offer.TaskNanoUsd == 0 {
		return nil, ErrProgramTemplateUnavailable
	}
	practice.Mined = min(offer.MinedCount, templateMinedTaskCount)
	tasks, unread := templateOwnTasks(snapshot.Files)
	practice.UnreadTasks = unread
	for i := range tasks {
		if tasks[i].countsFor("", skill) {
			practice.Own++
		}
	}
	have := practice.Mined + practice.Own
	practice.Drafts = self.program.practiceDrafts(have)
	practice.Sessions = templatePracticeSessionCount * practice.Drafts
	practice.MeasuredOn = max(have, practice.Needed)
	practice.Runs = practice.MeasuredOn * (2 + templateEvalRules(snapshot.Files, &self.program).rewordings) * self.program.EvalRunCount
	if math.MaxUint64/uint64(max(practice.Drafts, 1)) < offer.TaskNanoUsd || math.MaxUint64/uint64(max(practice.Runs, 1)) < offer.RunNanoUsd {
		return nil, ErrProgramStandingNotCovered
	}
	practice.DraftNanoUsd, practice.RunNanoUsd = uint64(practice.Drafts)*offer.TaskNanoUsd, uint64(practice.Runs)*offer.RunNanoUsd
	if budget < max(practice.DraftNanoUsd, practice.RunNanoUsd) {
		practice.AsksOverNanoUsd = budget
	}
	return practice, nil
}

// The figures as `ur` prints them.
func (self *ProgramTemplatePracticePreview) lines() []string {
	switch self.Reason {
	case templatePracticeNoSkill:
		return []string{fmt.Sprintf("The repository has no skill %s.", self.Skill)}
	case templatePracticeUnfit:
		return []string{fmt.Sprintf("The skill %s can't be practiced: its %s needs a name, a description and a text.", self.Skill, skillFileName)}
	}
	lines := []string{fmt.Sprintf("Tasks to judge %s: %d from merged pull requests, %d of your own. It needs %d", self.Path, self.Mined, self.Own, self.Needed)}
	for _, name := range self.UnreadTasks {
		lines = append(lines, fmt.Sprintf("%s isn't a task: it needs task and check", name))
	}
	if self.Drafts != 0 {
		lines = append(lines, fmt.Sprintf("Drafts %d tasks in at most %d sessions, for up to %s", self.Drafts, self.Sessions, approvalComputeUsd(self.DraftNanoUsd)),
			fmt.Sprintf("The tasks go to %s in a pull request. One counts once you merge it.", self.TasksPath),
			fmt.Sprintf("Then it measures the skill on %d tasks or more, about %s for %d runs", self.MeasuredOn, approvalComputeUsd(self.RunNanoUsd), self.Runs))
	} else {
		lines = append(lines, fmt.Sprintf("Measures the skill on %d tasks, about %s for %d runs. No task is drafted", self.MeasuredOn, approvalComputeUsd(self.RunNanoUsd), self.Runs))
	}
	if self.AsksOverNanoUsd != 0 {
		lines = append(lines, fmt.Sprintf("It asks you once before a run spends more than %s.", approvalComputeUsd(self.AsksOverNanoUsd)))
	}
	return lines
}

// See programTemplatePracticeProvider. The history is read at the offer's own commit, and nothing of it runs.
func (self *programTemplateNative) TemplatePractice(ctx context.Context, owner ProgramTemplateOwner, repository, base, task, skill, model string) (ProgramTemplatePracticeOffer, error) {
	none := ProgramTemplatePracticeOffer{}
	place, err := self.place(ctx, repository)
	if err != nil {
		return none, err
	}
	harness, err := self.device.Harness()
	if err != nil {
		return none, err
	}
	drafter, err := harness.modelEntry(ctx, model)
	if err != nil {
		return none, err
	}
	// as the quote has it: the approval's own model on a runner, else the one the person's picks name
	measured := templateApproved(ctx).Model
	if measured == "" {
		if measured, err = self.model(ctx, task); err != nil {
			return none, err
		}
	}
	worker, err := harness.modelEntry(ctx, measured)
	if err != nil {
		return none, err
	}
	limits := self.settings.templateEval()
	offer := ProgramTemplatePracticeOffer{Skill: skill, TaskNanoUsd: limits.practicePrice(drafter.Entry)}
	// no library has this name, so the reading is kept beside theirs
	_, offer.MinedCount, err = self.libraries.at(repository, base, "", func() (bool, int, error) {
		history := &templateHistory{settings: self.settings, read: func(ctx context.Context, oid string) (string, []byte, error) {
			return self.repositories.object(ctx, place, oid)
		}}
		mined, err := history.evalCount(ctx, base, limits)
		return true, mined, err
	})
	if err != nil {
		return none, err
	}
	_, _, offer.RunNanoUsd = limits.price(worker.Entry)
	return offer, ctx.Err()
}

// The most that drafting one task costs on entry, in whole cents and never nothing.
func (self *ProgramTemplateEvalSettings) practicePrice(entry *InferCatalogEntry) uint64 {
	session := uint64(0)
	if harnessRunBudgetBinds(entry) {
		_, _, session = self.price(entry)
	}
	return templateDraftCents(templatePracticeSessionCount * session)
}

// What an install names beside its model: the library it teaches, or the skill it practices.
func (self *ProgramTemplatePreview) evalAim() (library, skill string) {
	if self.Teach != nil {
		library = self.Teach.Library
	}
	if self.Practice != nil {
		skill = self.Practice.Skill
	}
	return library, skill
}
