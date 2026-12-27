//go:build !ios_extension && !sidecar_http

// What the person is shown before a library is taught (DESIGN-UI T51, DESIGN-COMPUTE §54.6): how many tasks use it, how
// they are divided, and what it may cost. Too few tasks are said here, before anything is spent.
package sidecar

import (
	"context"
	"fmt"
	"math"
	"path"
	"slices"
)

// What the enclave's reader found of a library, for one repository at one commit. The figures a person reads are worked
// out from it here.
type ProgramTemplateTeachOffer struct {
	Library string
	// Whether the repository uses it at all.
	Used bool
	// Merged changes that use it and bring tests. The run proves before it spends anything that those tests failed before
	// the change and pass after it, and stops where too few do.
	MinedCount int
	// One run's estimated cost, and the most that the drafting model's session costs, a second try included.
	RunNanoUsd   uint64
	DraftNanoUsd uint64
}

// The reader's side of it, beside the quote for a drafting model.
type programTemplateTeachProvider interface {
	// The library as the offer's repository has it at the offer's base commit, with a skill written by model.
	TemplateLibrary(ctx context.Context, owner ProgramTemplateOwner, repository, base, task, library, model string) (ProgramTemplateTeachOffer, error)
}

// Why a library can't be taught (ProgramTemplateTeachPreview.Reason).
const (
	templateTeachFew      = "too_few_tasks"
	templateTeachNotUsed  = "library_not_used"
	templateTeachHasSkill = "has_skill"
)

// The part of a preview that teaching adds. It is under the preview's digest, so an install is of these figures.
type ProgramTemplateTeachPreview struct {
	Library string `json:"library"`
	Skill   string `json:"skill"`
	// Where a pull request would put it.
	Paths []string `json:"paths"`
	// Why it can't be, "" where it can.
	Reason string `json:"reason,omitempty"`
	Mined  int    `json:"mined"`
	Own    int    `json:"own"`
	// Files among the person's tasks that aren't one, and where the tasks go.
	UnreadTasks []string `json:"unread_tasks,omitempty"`
	TasksPath   string   `json:"tasks_path"`
	DraftedFrom int      `json:"drafted_from"`
	MeasuredOn  int      `json:"measured_on"`
	Needed      int      `json:"needed"`
	Runs        int      `json:"runs"`
	NanoUsd     uint64   `json:"nano_usd"`
	// The run's budget where the estimate is over it: a run asks once before it goes past.
	AsksOverNanoUsd uint64 `json:"asks_over_nano_usd,omitempty"`
}

// The plan's figures for a library, from the reader's offer and the repository's own files.
func (self *ProgramStanding) previewTeach(snapshot *ProgramTemplateRepository, library, model string, budget uint64) (*ProgramTemplateTeachPreview, error) {
	if library == "" {
		return nil, nil
	}
	if !templateLibraryFits(library) || snapshot == nil || snapshot.TeachOffer == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	offer, err := snapshot.TeachOffer(library, model)
	if err != nil {
		return nil, err
	}
	if offer.Library != library || offer.MinedCount < 0 || !offer.Used && offer.MinedCount != 0 || offer.RunNanoUsd == 0 {
		return nil, ErrProgramTemplateUnavailable
	}
	teach := &ProgramTemplateTeachPreview{Library: library, Skill: templateLibrarySkill(library), Mined: min(offer.MinedCount, templateMinedTaskCount), Needed: self.program.EvalTeachTaskCount, TasksPath: templateOwnTasksPath}
	teach.Paths, teach.Reason = templateTeachPaths(snapshot.Files, teach.Skill)
	tasks, unread := templateOwnTasks(snapshot.Files)
	teach.UnreadTasks = unread
	for _, task := range tasks {
		if task.Library == "" || task.Library == library {
			teach.Own++
		}
	}
	teach.DraftedFrom, teach.MeasuredOn = templateTeachSplit(teach.Mined + teach.Own)
	switch {
	case !offer.Used:
		teach.Reason = templateTeachNotUsed
	case teach.Reason == "" && teach.MeasuredOn < teach.Needed:
		teach.Reason = templateTeachFew
	}
	if teach.Reason != "" {
		return teach, nil
	}
	teach.Runs = self.program.EvalRunCount * (teach.DraftedFrom + 2*teach.MeasuredOn)
	if math.MaxUint64/uint64(teach.Runs) < offer.RunNanoUsd || math.MaxUint64-uint64(teach.Runs)*offer.RunNanoUsd < offer.DraftNanoUsd {
		return nil, ErrProgramStandingNotCovered
	}
	teach.NanoUsd = uint64(teach.Runs)*offer.RunNanoUsd + offer.DraftNanoUsd
	if budget < teach.NanoUsd {
		teach.AsksOverNanoUsd = budget
	}
	return teach, nil
}

// A SKILL.md in each skill folder the repository has, or in the one most harnesses share where it has none. A skill of
// this name is there already where one of them says so.
func templateTeachPaths(files map[string]string, skill string) (paths []string, reason string) {
	var folders []string
	for name, text := range files {
		folder := path.Dir(path.Dir(name))
		if path.Base(name) != skillFileName || !slices.Contains(skillFolders, folder) {
			continue
		}
		if !slices.Contains(folders, folder) {
			folders = append(folders, folder)
		}
		if declared, err := importDeclaredSkill([]byte(text)); path.Base(path.Dir(name)) == skill || err == nil && declared == skill {
			reason = templateTeachHasSkill
		}
	}
	if len(folders) == 0 {
		folders = []string{skillFolderAgents}
	}
	slices.Sort(folders)
	for _, folder := range folders {
		paths = append(paths, path.Join(folder, skill, skillFileName))
	}
	return paths, reason
}

// The template's one use of a library, and a model to write the skill with it.
func templateLibraryChoiceFits(template string, library string, model string) bool {
	return library == "" || template == "evals" && model != "" && templateLibraryFits(library)
}

// The figures as `ur` prints them.
func (self *ProgramTemplateTeachPreview) lines() []string {
	lines := []string{fmt.Sprintf("Tasks that use %s: %d from merged pull requests, %d of your own", self.Library, self.Mined, self.Own)}
	for _, name := range self.UnreadTasks {
		lines = append(lines, fmt.Sprintf("%s isn't a task: it needs task and check", name))
	}
	switch self.Reason {
	case templateTeachNotUsed:
		return append(lines, "This repository doesn't use it.")
	case templateTeachHasSkill:
		return append(lines, fmt.Sprintf("The repository already has the skill %s. Measure that one.", self.Skill))
	case templateTeachFew:
		return append(lines, fmt.Sprintf("Only %d tasks would be left to measure on, and it needs %d. Nothing runs and nothing is spent.", self.MeasuredOn, self.Needed),
			fmt.Sprintf("Add tasks of your own in %s, each a file with task and check.", self.TasksPath))
	}
	lines = append(lines, fmt.Sprintf("Written from %d tasks, measured on %d", self.DraftedFrom, self.MeasuredOn),
		fmt.Sprintf("About %s for %d runs", approvalComputeUsd(self.NanoUsd), self.Runs))
	if self.AsksOverNanoUsd != 0 {
		lines = append(lines, fmt.Sprintf("It asks you once before it spends more than %s.", approvalComputeUsd(self.AsksOverNanoUsd)))
	}
	lines = append(lines, "If it helps, a pull request adds the skill and waits for you.")
	for _, name := range self.Paths {
		lines = append(lines, "Skill "+name)
	}
	return lines
}
