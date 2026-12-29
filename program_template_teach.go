//go:build !ios_extension && !sidecar_http

// "Teach your agents this library" (DESIGN-COMPUTE §54.6): the eval suite writes a first skill for a library, a command
// or an internal tool that the person names in their repository.
//
//	without    every task is tried without a skill first
//	write      one model writes one skill, from the library's source and the failed runs of a quarter of the tasks
//	measure    the skill against none on the other tasks, its openings beside
//	propose    a pull request with the skill where it helps, which waits for the person's tap, and nothing where not
//
// A task comes from a merged change that uses the library, or from the person, with a check. A model drafts tasks for a
// skill alone (program_template_practice.go), and none of those counts here.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"math"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// How far a library's first skill came.
const (
	templateTeachMeasured = "measured"
	// Every practice run passed without one, so none was written.
	templateTeachNotNeeded = "not_needed"
	// The draft failed its checks twice, a command that doesn't work here among them, so nothing was measured.
	templateTeachDropped = "dropped"
)

// Fewer tasks than a verdict needs. Nothing runs and nothing is spent.
var errTemplateTeachFew = errors.New("too few tasks use the library to measure a skill for it")

// What a library's first skill is planned from.
type templateTeachArgs struct {
	Library string
	// Of the source the drafting model will read.
	LibrarySha256 ProgramSha256
	// The drafting model, and the most its session costs, a second try included.
	Model        string
	DraftNanoUsd uint64
	// Where the skill would go, each a SKILL.md in one of the repository's skill folders. The first is measured.
	Paths []string
	Form  SkillTranscriptForm
	Cell  templateEvalCell
	// All the reader found. Only those that use the library count.
	Examples []templateEvalExample
	Pilot    *templateEvalPilot
	// One run's estimated cost.
	RunNanoUsd uint64
	Rates      PickerRates
	Worker     PickerPrice
	Mentor     PickerPrice
}

// The tasks to write from and to measure on, fixed before the first run.
type templateTeachPlan struct {
	used atomic.Bool
	// Its tasks are those the skill is measured on.
	eval     *templateEvalPlan
	source   []ProgramEvalTask
	model    string
	paths    []string
	settings ProgramSettings
}

// The plan for a library that fits its limits and has the hash that was approved.
func newTemplateTeachPlan(args *templateTeachArgs, settings *ProgramSettings) (*templateTeachPlan, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if args == nil || !templateLibraryFits(args.Library) || args.LibrarySha256 == (ProgramSha256{}) || strings.TrimSpace(args.Model) == "" || len(args.Paths) == 0 ||
		args.Cell.Runs != settings.EvalRunCount {
		return nil, ErrProgramEvalEvidence
	}
	tasks, err := templateEvalTasks(slices.DeleteFunc(slices.Clone(args.Examples), func(example templateEvalExample) bool { return !example.uses }))
	if err != nil {
		return nil, err
	}
	if _, measured := templateTeachSplit(len(tasks)); measured < settings.EvalTeachTaskCount {
		return nil, errTemplateTeachFew
	}
	source, held, err := programEvalSplit(tasks)
	if err != nil {
		return nil, err
	}
	plan := &templateTeachPlan{source: source, model: args.Model, paths: slices.Clone(args.Paths), settings: *settings}
	plan.eval = &templateEvalPlan{
		preview: ProgramTemplateEvalPreview{Path: args.Paths[0], Skill: templateLibrarySkill(args.Library), RarelyOpenedBelow: settings.EvalRarelyOpenedBelow,
			Library: args.Library, LibrarySha256: args.LibrarySha256, Arms: 2},
		arms: []string{""}, form: args.Form, rates: args.Rates, worker: args.Worker, mentor: args.Mentor,
	}
	if err := plan.eval.freeze(args.Cell, held, args.Pilot, settings.EvalMargin, args.RunNanoUsd, len(source)+2*len(held)); err != nil {
		return nil, err
	}
	if math.MaxUint64-plan.eval.preview.PriceNanoUsd < args.DraftNanoUsd {
		return nil, ErrProgramEvalEvidence
	}
	plan.eval.preview.PriceNanoUsd += args.DraftNanoUsd
	return plan, nil
}

// How many of some tasks a skill is written from, and on how many it is measured.
func templateTeachSplit(count int) (source int, measured int) {
	return count / 4, count - count/4
}

// What came of it. A skill that was measured is the second arm's text.
type templateTeachResult struct {
	state  string
	source []ProgramEvalTask
	paths  []string
	// The pull request that adds it, only for one that helps.
	pull *ProgramTemplatePullStatus
}

// Tries, writes and measures. The price is agreed to first, over the budget by the ordinary request (kind 21).
func (self *templateTeachPlan) teach(ctx context.Context, worker templateEvalWorker, sources *ProgramEvalDraftSources, budget uint64, raise func(context.Context, uint64) error) (*ProgramTemplateEvalReport, *templateTeachResult, error) {
	if worker == nil || sources == nil || sources.AsWritten == nil || sources.Draft == nil || sources.Library == nil || !self.used.CompareAndSwap(false, true) {
		return nil, nil, ErrProgramEvalEvidence
	}
	if err := self.eval.admitPrice(ctx, budget, raise); err != nil {
		return nil, nil, err
	}
	guests := map[Id]bool{}
	practiced, err := self.eval.runArm(ctx, worker, "", self.source, nil, guests)
	if err != nil {
		return nil, nil, err
	}
	without, err := self.eval.runArm(ctx, worker, "", self.eval.tasks, nil, guests)
	if err != nil {
		return nil, nil, err
	}
	result := &templateTeachResult{state: templateTeachNotNeeded, source: slices.Clone(self.source), paths: slices.Clone(self.paths)}
	report := &ProgramTemplateEvalReport{Preview: self.eval.preview, Arms: []ProgramTemplateEvalArm{*without}}
	for _, task := range self.eval.tasks {
		report.Tasks = append(report.Tasks, task.Name)
	}
	practice, err := sources.practice(ctx, self.source, self.eval.preview.Runs, self.model, "", true, self.settings.EvalDraftByteCount)
	if err != nil {
		return nil, nil, err
	}
	// the runs the model reads are the ones that were graded
	passed := 0.0
	for _, mean := range practiced.TaskMeans {
		passed += mean * float64(self.eval.preview.Runs)
	}
	if int(math.Round(passed)) != practice.runCount-practice.failedCount {
		return nil, nil, ErrProgramEvalEvidence
	}
	if practice.failedCount == 0 {
		return report, result, nil
	}
	text, err := self.write(ctx, sources, practice)
	if err != nil {
		return nil, nil, err
	}
	if text == "" {
		result.state = templateTeachDropped
		return report, result, nil
	}
	self.eval.arms = []string{"", text}
	self.eval.preview.RuleSha256 = sha256.Sum256([]byte(text))
	with, err := self.eval.runArm(ctx, worker, text, self.eval.tasks, report.Arms, guests)
	if err != nil {
		return nil, nil, err
	}
	report.Preview = self.eval.preview
	report.Arms = append(report.Arms, *with)
	report.cluster(self.eval.tasks)
	result.state = templateTeachMeasured
	return report, result, ctx.Err()
}

// Has the model write the skill, "" for one that was given up.
func (self *templateTeachPlan) write(ctx context.Context, sources *ProgramEvalDraftSources, practice *programEvalPractice) (string, error) {
	source, err := sources.Library(ctx)
	if err != nil {
		return "", err
	}
	if !programEvalDraftText(source, self.settings.EvalDraftByteCount) || sha256.Sum256([]byte(source)) != self.eval.preview.LibrarySha256 {
		return "", ErrProgramEvalEvidence
	}
	skill := self.eval.preview.Skill
	defaults := DefaultSkillSettings()
	ask := &ProgramEvalDraftAsk{Model: self.model, Scope: programEvalScopeLibrary, Instructions: programEvalTeachInstructions(self.eval.preview.Library, skill, self.eval.preview.Path),
		Evidence: practice.evidence + HarnessUntrustedText("the library's source", source) + "\n"}
	text, _, err := sources.write(ctx, ask, self.source[0], &self.settings, func(text string) string {
		return skillFault(text, skill, defaults.DescriptionCharCount, defaults.TextBodyByteCount)
	})
	return text, err
}

// A library is written for again only once it, the model or the CLI changed, and at most once a month. A skill the
// person merged is from then on measured like any other of the repository's.
func (self ProgramTemplateEvalPreview) teachDue(previous ProgramTemplateEvalPreview, then time.Time, now time.Time) bool {
	if then.IsZero() || self.Library != previous.Library {
		return true
	}
	return !now.Before(then.AddDate(0, 1, 0)) &&
		(self.LibrarySha256 != previous.LibrarySha256 || self.Model != previous.Model || self.CliVersion != previous.CliVersion)
}

// The files a pull request would add, one in each of the repository's skill folders.
func (self *templateTeachResult) changes(text string) []ProgramTemplateChange {
	var changes []ProgramTemplateChange
	for _, name := range self.paths {
		changes = append(changes, ProgramTemplateChange{Path: name, Action: "new", After: text})
	}
	return changes
}

// A library, command or tool as a person names it: one plain line.
func templateLibraryFits(library string) bool {
	return library != "" && library == strings.TrimSpace(library) && utf8.RuneCountInString(library) <= templateLibraryCharCount && programPlainText(library, false)
}

const (
	templateLibraryCharCount = 200
	templateSkillCharCount   = 64
)

// The name of a library's skill: the last part of its own, without a major version, in the letters a skill's name has.
func templateLibrarySkill(library string) string {
	parts := strings.Split(strings.ToLower(library), "/")
	name := parts[len(parts)-1]
	if version, ok := strings.CutPrefix(name, "v"); ok && 1 < len(parts) && version != "" && strings.Trim(version, "0123456789") == "" {
		name = parts[len(parts)-2]
	}
	var skill strings.Builder
	for _, r := range name {
		switch {
		case 'a' <= r && r <= 'z' || '0' <= r && r <= '9':
			skill.WriteRune(r)
		case skill.Len() != 0 && !strings.HasSuffix(skill.String(), "-"):
			skill.WriteByte('-')
		}
	}
	name = skill.String()
	name = strings.Trim(name[:min(len(name), templateSkillCharCount)], "-")
	switch {
	case name == "":
		return "library"
	case name == SkillName || strings.HasPrefix(name, SkillName+"-"):
		// the release's own names are taken
		return "use-" + name
	}
	return name
}

// A task the person added: what to do, and the command that ends with 0 when it is done.
type templateOwnTask struct {
	// Its file's name without its ending, and that file.
	Name string `yaml:"-"`
	File string `yaml:"-"`
	Task string `yaml:"task"`
	// Never seen by an agent under test: the file is taken out of every arm's checkout.
	Check string `yaml:"check"`
	// The library or the skill it is for, "" for both in a task that counts for any.
	Library string `yaml:"library,omitempty"`
	Skill   string `yaml:"skill,omitempty"`
	// The files it starts from, laid over the repository's before an agent works, and what a right result changes, by
	// path, nil for a file that goes. The solution, like the check, is never within an agent's reach.
	Files    map[string]string  `yaml:"files,omitempty"`
	Solution map[string]*string `yaml:"solution,omitempty"`
}

// Whether everything in the task's file can be used as it stands.
func (self *templateOwnTask) valid() bool {
	if strings.TrimSpace(self.Task) == "" || strings.TrimSpace(self.Check) == "" || !programPlainText(self.Task, true) || !programPlainText(self.Check, true) ||
		self.Library != "" && !templateLibraryFits(self.Library) || self.Skill != "" && (self.Library != "" || !importSkillName(self.Skill)) {
		return false
	}
	for name, text := range self.Files {
		if !templatePracticePath(name) || !templatePracticeText(text) {
			return false
		}
	}
	for name, text := range self.Solution {
		if !templatePath(name) || text != nil && !templatePracticeText(*text) {
			return false
		}
	}
	return templateGuestPaths(self.Files)
}

// The person's tasks in the repository's own tree, each a file under .ur/evals/tasks, and the files that aren't one.
// Only what is merged is in that tree, so whoever proposed a task, the person has taken its check.
func templateOwnTasks(files map[string]string) (tasks []templateOwnTask, unread []string) {
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if !templateOwnTaskFile(name) {
			continue
		}
		var task templateOwnTask
		decoder := yaml.NewDecoder(bytes.NewReader([]byte(files[name])))
		decoder.KnownFields(true)
		if decoder.Decode(&task) != nil || decoder.Decode(&yaml.Node{}) != io.EOF || !task.valid() {
			unread = append(unread, name)
			continue
		}
		task.Name, task.File = strings.TrimSuffix(path.Base(name), path.Ext(name)), name
		tasks = append(tasks, task)
	}
	return tasks, unread
}
