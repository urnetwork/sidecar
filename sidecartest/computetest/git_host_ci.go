//go:build !js

// FakeGitHost's CI (git_host.go; DESIGN-COMPUTE §41.6, §41.12, §41.15). The workflow files a commit holds, under
// .github/workflows or .forgejo/workflows, make the runs: a branch's push starts those on push, a pull request opened,
// moved or opened again those on pull_request, from the head's own files, and ScheduleCi those on schedule. A pull
// request's jobs run on its head, as Forgejo documents, where GitHub merges that with the base first. Nothing here runs
// a step: a job's outcome is its script's (ScriptCi), a function of the test's that is given the job as the file wrote
// it, its needs' outcomes, the commit's files and the paths changed, and may check the tree out and run what it likes,
// or FakeGitCiShell, which runs the job's own steps. A job no script decides fails, and Err names it.
//
// Jobs run at once, each once its needs have ended, so a script that waits holds its job in progress. A job runs where
// its if says so (fakeGitCiCondition), which without one is where all it needs passed, and is skipped elsewhere; the
// trigger's types, branches, tags and paths are kept, and a commit whose message says [skip ci] starts nothing on a
// push or a pull request, nor does the history a test gives (a repository's first commit, AddMergedPull). Each job is a
// check run on the commit, with its script's log and notes, beside the statuses others post (SetStatus). A run can be
// run again (RerunCi), each time a new attempt. A matrix, a reusable workflow and a condition past those the fake reads
// make a job that no script decides. A pushed tag starts nothing.
//
// Safe for concurrent use.

package computetest

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// What started a run (identifiers).
const (
	FakeGitCiPush        = "push"
	FakeGitCiPullRequest = "pull_request"
	FakeGitCiSchedule    = "schedule"
)

// Where a job stands, and how it ended (identifiers).
const (
	FakeGitCiQueued     = "queued"
	FakeGitCiInProgress = "in_progress"
	FakeGitCiCompleted  = "completed"

	FakeGitCiSuccess        = "success"
	FakeGitCiFailure        = "failure"
	FakeGitCiNeutral        = "neutral"
	FakeGitCiCancelled      = "cancelled"
	FakeGitCiSkipped        = "skipped"
	FakeGitCiStartupFailure = "startup_failure"
)

// A note on lines of a file (a check run's annotation).
type FakeGitAnnotation struct {
	Path      string
	StartLine int
	// 0 takes StartLine.
	EndLine int
	// notice, warning or failure; empty takes warning.
	Level   string
	Title   string
	Message string
}

// How a job went (FakeGitCiScript).
type FakeGitCiResult struct {
	// One of the outcomes above; empty takes success.
	Conclusion  string
	Log         string
	Title       string
	Summary     string
	Annotations []*FakeGitAnnotation
	// What needs.<job>.outputs.<name> reads in the jobs that need this one.
	Outputs map[string]string
}

// One step as the workflow file writes it.
type FakeGitCiStep struct {
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	If   string            `yaml:"if"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	// What else the file says of it, by key.
	Other map[string]any `yaml:",inline"`
}

// One job a script decides.
type FakeGitCiJob struct {
	Repository string
	// The event, the branch and commit it runs on, and for a pull request its number.
	Event  string
	Branch string
	Commit string
	Pull   int
	// The branch the pull request is against, and its title as the job started.
	Base      string
	PullTitle string
	// The workflow file's path and name, and the job's id and shown name.
	Workflow     string
	WorkflowName string
	Job          string
	Name         string
	If           string
	Steps        []FakeGitCiStep
	// The workflow's env and the job's over it.
	Env map[string]string
	// What else the file says of the job, by key, the workflow's defaults among it.
	Other map[string]any
	// Its needs' outcomes by job id, and the outputs of each.
	Needs       map[string]string
	NeedOutputs map[string]map[string]string
	// 1 for a run's first.
	Attempt int

	host       *FakeGitHost
	repository *fakeGitRepository
	// what the change is measured from: the merge base for a pull request, the commit before for a push
	since string
}

// A file at the job's commit; false where it holds none.
func (self *FakeGitCiJob) File(ctx context.Context, name string) (string, bool, error) {
	return self.host.fileAt(ctx, self.repository, self.Commit, name)
}

// The paths the job's pull request or push changed.
func (self *FakeGitCiJob) Changed(ctx context.Context) ([]string, error) {
	return self.host.changedPaths(ctx, self.repository, self.since, self.Commit)
}

// Writes the commit's files into dir, a folder the script made.
func (self *FakeGitCiJob) Checkout(ctx context.Context, dir string) error {
	archive, err := self.host.git(ctx, self.repository, nil, "archive", "--format=tar", self.Commit)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	reader := tar.NewReader(bytes.NewReader(archive))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(strings.TrimSuffix(header.Name, "/"))
		switch header.Typeflag {
		case tar.TypeDir:
			err = root.MkdirAll(name, 0o755)
		case tar.TypeSymlink:
			err = root.Symlink(header.Linkname, name)
		case tar.TypeReg:
			var file *os.File
			if file, err = root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(header.Mode)&0o777); err == nil {
				_, copyErr := io.Copy(file, reader)
				err = errors.Join(copyErr, file.Close())
			}
		}
		if err != nil {
			return err
		}
	}
}

// Decides a job. ctx ends with the host; an error fails the job and is kept for Err.
type FakeGitCiScript func(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error)

type fakeGitCiScript struct {
	repository string
	job        string
	script     FakeGitCiScript
}

// Decides jobs from now on: those of repository, every one where empty, whose id or shown name is job, every one where
// empty. The latest given wins.
func (self *FakeGitHost) ScriptCi(repository string, job string, script FakeGitCiScript) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ciScripts = append(self.ciScripts, &fakeGitCiScript{repository: repository, job: job, script: script})
}

// A script that always answers result.
func FakeGitCiAnswer(result *FakeGitCiResult) FakeGitCiScript {
	return func(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error) {
		return result, nil
	}
}

// The script of a gate that tells the truth (§41.15): passes only where every job it needs did, and names the rest.
func FakeGitCiGate(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error) {
	log := []string{}
	for _, need := range slices.Sorted(maps.Keys(job.Needs)) {
		if job.Needs[need] != FakeGitCiSuccess {
			log = append(log, job.Needs[need]+": "+need)
		}
	}
	if len(log) == 0 {
		return &FakeGitCiResult{Conclusion: FakeGitCiSuccess, Title: "every gate job passed"}, nil
	}
	return &FakeGitCiResult{Conclusion: FakeGitCiFailure, Title: strings.Join(log, ", "), Log: strings.Join(log, "\n") + "\n"}, nil
}

func (self *FakeGitHost) ciScriptOf(repository string, job *FakeGitCiJob) FakeGitCiScript {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, script := range slices.Backward(self.ciScripts) {
		if (script.repository == "" || strings.EqualFold(script.repository, repository)) && (script.job == "" || script.job == job.Job || script.job == job.Name) {
			return script.script
		}
	}
	return nil
}

// A workflow file's parts the fake reads.
type fakeGitWorkflow struct {
	Name string                    `yaml:"name"`
	On   yaml.Node                 `yaml:"on"`
	Env  map[string]string         `yaml:"env"`
	Jobs map[string]fakeGitCiNamed `yaml:"jobs"`
	// what every job's own defaults are laid over
	Defaults any `yaml:"defaults"`
}

type fakeGitCiNamed struct {
	Name  string            `yaml:"name"`
	If    yaml.Node         `yaml:"if"`
	Needs yaml.Node         `yaml:"needs"`
	Env   map[string]string `yaml:"env"`
	Steps []FakeGitCiStep   `yaml:"steps"`
	// a matrix, and a job of another workflow's, neither of which the fake reads
	Strategy yaml.Node `yaml:"strategy"`
	Uses     string    `yaml:"uses"`

	Other map[string]any `yaml:",inline"`
}

// A trigger's filters.
type fakeGitCiFilter struct {
	Types          []string `yaml:"types"`
	Tags           []string `yaml:"tags"`
	TagsIgnore     []string `yaml:"tags-ignore"`
	Branches       []string `yaml:"branches"`
	BranchesIgnore []string `yaml:"branches-ignore"`
	Paths          []string `yaml:"paths"`
	PathsIgnore    []string `yaml:"paths-ignore"`
}

// One string or a list of them, as YAML lets a workflow write either.
func fakeGitCiStrings(node *yaml.Node) []string {
	list := []string{}
	if node.Kind == yaml.ScalarNode && node.Value != "" {
		return []string{node.Value}
	}
	node.Decode(&list)
	return list
}

// The filter the workflow gives event; false where it doesn't start on it.
func (self *fakeGitWorkflow) startsOn(event string) (*fakeGitCiFilter, bool, error) {
	filter := &fakeGitCiFilter{}
	if self.On.Kind != yaml.MappingNode {
		return filter, slices.Contains(fakeGitCiStrings(&self.On), event), nil
	}
	events := map[string]yaml.Node{}
	if err := self.On.Decode(&events); err != nil {
		return nil, false, err
	}
	node, ok := events[event]
	if !ok || node.Kind != yaml.MappingNode {
		return filter, ok, nil
	}
	return filter, true, node.Decode(filter)
}

// Whether name matches a filter's patterns: * within a folder's name, ** across them, and a pattern after ! taking back
// what those before it matched.
func fakeGitCiMatches(patterns []string, name string) bool {
	matched := false
	for _, pattern := range patterns {
		bare, takesBack := strings.CutPrefix(pattern, "!")
		if fakeGitGlob(strings.Split(bare, "/"), strings.Split(name, "/")) {
			matched = !takesBack
		}
	}
	return matched
}

func fakeGitGlob(pattern []string, name []string) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}
	if pattern[0] == "**" {
		for i := range len(name) + 1 {
			if fakeGitGlob(pattern[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	matched, _ := path.Match(pattern[0], name[0])
	return matched && fakeGitGlob(pattern[1:], name[1:])
}

// The pull request actions a trigger that names none starts on.
var fakeGitCiPullActions = []string{"opened", "synchronize", "reopened"}

// Whether a run's trigger passes the filter, given the branch it is for and the paths it changed.
func (self *fakeGitCiFilter) passes(trigger *fakeGitCiTrigger, branch string, changed []string) bool {
	switch trigger.event {
	case FakeGitCiPullRequest:
		types := self.Types
		if types == nil {
			types = fakeGitCiPullActions
		}
		if !slices.Contains(types, trigger.action) {
			return false
		}
	case FakeGitCiPush:
		// a filter of tags alone takes no branch
		if 0 < len(self.Tags)+len(self.TagsIgnore) && len(self.Branches)+len(self.BranchesIgnore) == 0 {
			return false
		}
	}
	if 0 < len(self.Branches) && !fakeGitCiMatches(self.Branches, branch) || fakeGitCiMatches(self.BranchesIgnore, branch) {
		return false
	}
	if 0 < len(self.Paths) && !slices.ContainsFunc(changed, func(name string) bool { return fakeGitCiMatches(self.Paths, name) }) {
		return false
	}
	return len(self.PathsIgnore) == 0 || slices.ContainsFunc(changed, func(name string) bool { return !fakeGitCiMatches(self.PathsIgnore, name) })
}

// Whether a path is a workflow's.
func fakeGitWorkflowPath(name string) bool {
	folder := fakeGitFolder(name)
	return folder == ".github/workflows" || folder == ".forgejo/workflows" || folder == ".gitea/workflows"
}

// What starts a run.
type fakeGitCiTrigger struct {
	event string
	// what happened to a pull request
	action string
	branch string
	commit string
	// a push's commit before, or a pull request's base; empty for none
	before string
	pull   int
}

// One run as it stands (CiRuns).
type FakeGitCiRun struct {
	Id         int64
	Repository string
	Workflow   string
	Name       string
	Event      string
	Branch     string
	Commit     string
	Pull       int
	Attempt    int
	Status     string
	Conclusion string
	Jobs       []*FakeGitCiJobRun
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// One job of a run, which is a check run too.
type FakeGitCiJobRun struct {
	Id          int64
	Job         string
	Name        string
	Attempt     int
	Status      string
	Conclusion  string
	Title       string
	Summary     string
	Log         string
	Annotations []*FakeGitAnnotation
	StartedAt   time.Time
	CompletedAt time.Time
}

type fakeGitCiRun struct {
	run     FakeGitCiRun
	trigger fakeGitCiTrigger
	file    *fakeGitWorkflow
	// this attempt's jobs by id, each closed as it ends
	jobs map[string]*fakeGitCiJobState
	// closed as the attempt ends
	done chan struct{}
}

type fakeGitCiJobState struct {
	check *fakeGitCheck
	// whether it or a job it waited for failed, and its outputs, set before done
	failed  bool
	outputs map[string]string
	done    chan struct{}
}

// A check run on a commit: a CI job's, or one an outside party posted.
type fakeGitCheck struct {
	job    FakeGitCiJobRun
	commit string
	// nil for an outside party's
	run *fakeGitCiRun
	// superseded by a later attempt
	old bool
	app string
}

// A status an outside party posted on a commit.
type FakeGitStatus struct {
	Context     string
	State       string
	Description string
	TargetUrl   string
	Login       string
	At          time.Time
}

// A file at a commit.
func (self *FakeGitHost) fileAt(ctx context.Context, repository *fakeGitRepository, commit string, name string) (string, bool, error) {
	entries, err := self.git(ctx, repository, nil, "ls-tree", "-z", "--full-tree", commit, "--", name)
	if err != nil {
		return "", false, err
	}
	fields := strings.Fields(string(entries))
	if len(fields) < 3 || fields[1] != "blob" {
		return "", false, nil
	}
	body, err := self.git(ctx, repository, nil, "cat-file", "blob", fields[2])
	return string(body), err == nil, err
}

// The paths changed since base; every one where base is empty.
func (self *FakeGitHost) changedPaths(ctx context.Context, repository *fakeGitRepository, base string, commit string) ([]string, error) {
	args := []string{"diff-tree", "-r", "-z", "--name-only", "--no-commit-id"}
	if base == "" {
		args = []string{"ls-tree", "-r", "-z", "--name-only", "--full-tree", commit}
	} else {
		args = append(args, base, commit)
	}
	out, err := self.git(ctx, repository, nil, args...)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Split(string(out), "\x00"), func(name string) bool { return name == "" }), nil
}

// History a test gives, from before its CI matters: no run starts for it.
type fakeGitHistoryKey struct{}

func fakeGitHistory(ctx context.Context) context.Context {
	return context.WithValue(ctx, fakeGitHistoryKey{}, true)
}

// Starts the runs a trigger's commit asks for, each before the push that caused it is answered.
func (self *FakeGitHost) startCi(ctx context.Context, repository *fakeGitRepository, trigger *fakeGitCiTrigger) error {
	if ctx.Value(fakeGitHistoryKey{}) != nil {
		return nil
	}
	entries, err := self.tree(ctx, repository, trigger.commit, true)
	if err != nil {
		return err
	}
	if trigger.event != FakeGitCiSchedule {
		commits, err := self.commits(ctx, repository, 1, trigger.commit)
		if err != nil {
			return err
		}
		if len(commits) == 1 && (strings.Contains(commits[0].Message, "[skip ci]") || strings.Contains(commits[0].Message, "[ci skip]")) {
			return nil
		}
	}
	base := trigger.before
	filterBranch := trigger.branch
	if trigger.event == FakeGitCiPullRequest {
		if base, err = self.mergeBase(ctx, repository, trigger.before, trigger.commit); err != nil {
			return err
		}
		filterBranch = self.pullView(repository, self.pullNumbered(repository, trigger.pull)).Base
	}
	var changed []string
	for _, entry := range entries {
		if entry.kind != "blob" || !fakeGitWorkflowPath(entry.path) || path.Ext(entry.path) != ".yml" && path.Ext(entry.path) != ".yaml" {
			continue
		}
		if changed == nil {
			if changed, err = self.changedPaths(ctx, repository, base, trigger.commit); err != nil {
				return err
			}
		}
		text, _, err := self.fileAt(ctx, repository, trigger.commit, entry.path)
		if err != nil {
			return err
		}
		file := &fakeGitWorkflow{}
		readErr := yaml.Unmarshal([]byte(text), file)
		var filter *fakeGitCiFilter
		starts := true
		if readErr == nil {
			filter, starts, readErr = file.startsOn(trigger.event)
		}
		if readErr == nil && (!starts || !filter.passes(trigger, filterBranch, changed)) {
			continue
		}
		self.startRun(repository, trigger, base, entry.path, file, readErr)
	}
	return nil
}

// Whether every job's needs name jobs of the file and no job waits on itself.
func (self *fakeGitWorkflow) ordered() error {
	if len(self.Jobs) == 0 {
		return fmt.Errorf("%w: a workflow with no jobs", ErrFakeGitArgs)
	}
	settled := map[string]bool{}
	for range self.Jobs {
		for id, job := range self.Jobs {
			if !slices.ContainsFunc(fakeGitCiStrings(&job.Needs), func(need string) bool { return !settled[need] }) {
				settled[id] = true
			}
		}
	}
	if len(settled) != len(self.Jobs) {
		return fmt.Errorf("%w: a job needs one that never ends", ErrFakeGitArgs)
	}
	return nil
}

func (self *FakeGitHost) startRun(repository *fakeGitRepository, trigger *fakeGitCiTrigger, base string, file string, workflow *fakeGitWorkflow, readErr error) {
	now := self.now()
	name := workflow.Name
	if name == "" {
		name = file
	}
	if readErr == nil {
		readErr = workflow.ordered()
	}
	run := func() *fakeGitCiRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run := &fakeGitCiRun{trigger: *trigger, file: workflow, run: FakeGitCiRun{
			Id: self.nextIdWithLock(), Workflow: file, Name: name, Event: trigger.event, Branch: trigger.branch, Commit: trigger.commit, Pull: trigger.pull,
			Status: FakeGitCiQueued, CreatedAt: now, UpdatedAt: now,
		}}
		run.trigger.before = base
		repository.runs = append(repository.runs, run)
		if readErr != nil {
			run.run.Attempt, run.run.Status, run.run.Conclusion = 1, FakeGitCiCompleted, FakeGitCiStartupFailure
			run.done = make(chan struct{})
			close(run.done)
		}
		return run
	}()
	if readErr == nil {
		self.attempt(repository, run, nil)
	}
}

// How things stand where a condition is judged: in a job, the jobs it needs; in a step, the steps before it.
type fakeGitCiStanding struct {
	job    *FakeGitCiJob
	passed bool
	failed bool
}

// What a condition compares: a value of the job's (FakeGitCiJob.value) with a string.
var fakeGitCiCompares = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(==|!=)\s*'([^']*)'$`)

// What a need is asked for.
var fakeGitCiNeed = regexp.MustCompile(`^needs\.([A-Za-z0-9_-]+)\.(?:result|outputs\.([A-Za-z0-9_-]+))$`)

// What name reads in the job: github.event_name, github.event.pull_request.title, which is empty where the event has no
// pull request, needs.<job>.result or needs.<job>.outputs.<name>, a job that didn't pass having no outputs. False for any other, a job it doesn't need, and an output that job's script never gave.
func (self *FakeGitCiJob) value(name string) (string, bool) {
	switch name {
	case "github.event_name":
		return self.Event, true
	case "github.event.pull_request.title":
		return self.PullTitle, true
	}
	need := fakeGitCiNeed.FindStringSubmatch(name)
	if need == nil {
		return "", false
	}
	result, ok := self.Needs[need[1]]
	if need[2] == "" || !ok {
		return result, ok
	}
	output, ok := self.NeedOutputs[need[1]][need[2]]
	return output, ok || result != FakeGitCiSuccess
}

// Whether a job's or a step's if lets it run: success(), failure(), always(), cancelled(), true, false and a comparison
// of one of the job's values, each of which ! may turn and && joins. One that asks for no status waits for success too.
// Nothing here is ever cancelled. Any other condition is ErrFakeGitUnscripted.
func fakeGitCiCondition(condition string, standing *fakeGitCiStanding) (bool, error) {
	condition = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(condition), "${{"), "}}"))
	goes, asked := true, false
	for _, part := range strings.Split(condition, "&&") {
		term, turned := strings.CutPrefix(strings.TrimSpace(part), "!")
		holds := false
		switch term = strings.TrimSpace(term); term {
		case "success()":
			holds, asked = standing.passed, true
		case "failure()":
			holds, asked = standing.failed, true
		case "always()":
			holds, asked = true, true
		case "cancelled()":
			asked = true
		case "", "true":
			holds = true
		case "false":
		default:
			compared := fakeGitCiCompares.FindStringSubmatch(term)
			if compared == nil || turned {
				return false, fmt.Errorf("%w: a condition %q", ErrFakeGitUnscripted, condition)
			}
			value, ok := standing.job.value(compared[1])
			if !ok {
				return false, fmt.Errorf("%w: %q in a condition %q", ErrFakeGitUnscripted, compared[1], condition)
			}
			holds = (value == compared[3]) == (compared[2] == "==")
		}
		goes = goes && holds != turned
	}
	return goes && (asked || standing.passed), nil
}

// Runs a run's jobs once more, those in keep standing as they ended.
func (self *FakeGitHost) attempt(repository *fakeGitRepository, run *fakeGitCiRun, keep map[string]bool) {
	ids := slices.Sorted(maps.Keys(run.file.Jobs))
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		previous := run.jobs
		run.run.Attempt += 1
		run.run.Status, run.run.Conclusion = FakeGitCiInProgress, ""
		run.done = make(chan struct{})
		run.jobs = map[string]*fakeGitCiJobState{}
		for _, id := range ids {
			if before := previous[id]; before != nil && keep[id] {
				run.jobs[id] = before
				continue
			} else if before != nil {
				before.check.old = true
			}
			shown := run.file.Jobs[id].Name
			if shown == "" {
				shown = id
			}
			check := &fakeGitCheck{commit: run.run.Commit, run: run, app: "actions", job: FakeGitCiJobRun{
				Id: self.nextIdWithLock(), Job: id, Name: shown, Attempt: run.run.Attempt, Status: FakeGitCiQueued,
			}}
			run.jobs[id] = &fakeGitCiJobState{check: check, done: make(chan struct{})}
			repository.checks = append(repository.checks, check)
		}
		self.jobGroup.Add(1 + len(ids))
		return true
	}()
	if !started {
		return
	}
	for _, id := range ids {
		go func() {
			defer self.jobGroup.Done()
			if !keep[id] {
				self.runJob(repository, run, id)
			}
		}()
	}
	go func() {
		defer self.jobGroup.Done()
		for _, id := range ids {
			<-run.jobs[id].done
		}
		now := self.now()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run.run.Status, run.run.Conclusion, run.run.UpdatedAt = FakeGitCiCompleted, FakeGitCiSuccess, now
		skipped := 0
		for _, id := range ids {
			switch run.jobs[id].check.job.Conclusion {
			case FakeGitCiSkipped:
				skipped += 1
			case FakeGitCiSuccess, FakeGitCiNeutral:
			case FakeGitCiCancelled:
				if run.run.Conclusion == FakeGitCiSuccess {
					run.run.Conclusion = FakeGitCiCancelled
				}
			default:
				run.run.Conclusion = FakeGitCiFailure
			}
		}
		if skipped == len(ids) {
			run.run.Conclusion = FakeGitCiSkipped
		}
		close(run.done)
	}()
}

// One job: its needs, its if, then its script.
func (self *FakeGitHost) runJob(repository *fakeGitRepository, run *fakeGitCiRun, id string) {
	state := run.jobs[id]
	named := run.file.Jobs[id]
	defer close(state.done)
	job := &FakeGitCiJob{
		Event: run.trigger.event, Branch: run.trigger.branch, Commit: run.trigger.commit, Pull: run.trigger.pull,
		Workflow: run.run.Workflow, WorkflowName: run.run.Name, Job: id, Name: state.check.job.Name, If: named.If.Value, Steps: named.Steps,
		Needs: map[string]string{}, NeedOutputs: map[string]map[string]string{}, Attempt: state.check.job.Attempt, host: self, repository: repository, since: run.trigger.before, Env: maps.Clone(run.file.Env),
		Other: map[string]any{},
	}
	if run.file.Defaults != nil {
		job.Other["defaults"] = run.file.Defaults
	}
	maps.Copy(job.Other, named.Other)
	if job.Env == nil {
		job.Env = map[string]string{}
	}
	maps.Copy(job.Env, named.Env)
	job.Repository = self.fullNameOf(repository)
	if job.Pull != 0 {
		pull := self.pullView(repository, self.pullNumbered(repository, job.Pull))
		job.Base, job.PullTitle = pull.Base, pull.Title
	}
	standing := &fakeGitCiStanding{job: job, passed: true}
	for _, need := range fakeGitCiStrings(&named.Needs) {
		<-run.jobs[need].done
		conclusion := func() string {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return run.jobs[need].check.job.Conclusion
		}()
		job.Needs[need], job.NeedOutputs[need] = conclusion, maps.Clone(run.jobs[need].outputs)
		standing.passed = standing.passed && conclusion == FakeGitCiSuccess
		standing.failed = standing.failed || run.jobs[need].failed
	}
	end := func(result *FakeGitCiResult) {
		conclusion := result.Conclusion
		if conclusion == "" {
			conclusion = FakeGitCiSuccess
		}
		state.failed, state.outputs = standing.failed || conclusion == FakeGitCiFailure, maps.Clone(result.Outputs)
		now := self.now()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		check := &state.check.job
		check.Status, check.Conclusion, check.CompletedAt = FakeGitCiCompleted, conclusion, now
		check.Log, check.Title, check.Summary = result.Log, result.Title, result.Summary
		check.Annotations = nil
		for _, annotation := range result.Annotations {
			copied := *annotation
			if copied.EndLine == 0 {
				copied.EndLine = copied.StartLine
			}
			if copied.Level == "" {
				copied.Level = "warning"
			}
			check.Annotations = append(check.Annotations, &copied)
		}
	}
	unread := func(why string) {
		err := self.keepUnscripted("CI job %q of %s in %s%s", job.Name, job.Workflow, job.Repository, why)
		end(&FakeGitCiResult{Conclusion: FakeGitCiFailure, Log: err.Error() + "\n"})
	}
	goes, err := fakeGitCiCondition(job.If, standing)
	if err != nil {
		unread(fmt.Sprintf(", with a condition %q", job.If))
		return
	}
	if !goes {
		end(&FakeGitCiResult{Conclusion: FakeGitCiSkipped})
		return
	}
	now := self.now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state.check.job.Status, state.check.job.StartedAt = FakeGitCiInProgress, now
	}()
	script := self.ciScriptOf(job.Repository, job)
	if named.Uses != "" || !named.Strategy.IsZero() {
		script = nil
	}
	if script == nil {
		unread("")
		return
	}
	result, err := script(self.ctx, job)
	switch {
	case self.ctx.Err() != nil:
		end(&FakeGitCiResult{Conclusion: FakeGitCiCancelled})
	case err != nil:
		self.keep(fmt.Errorf("computetest: CI job %q of %s: %w", job.Name, job.Repository, err))
		end(&FakeGitCiResult{Conclusion: FakeGitCiFailure, Log: err.Error() + "\n"})
	case result == nil:
		end(&FakeGitCiResult{})
	default:
		end(result)
	}
}

func (self *fakeGitCheck) viewWithLock() *FakeGitCiJobRun {
	view := self.job
	view.Annotations = nil
	for _, annotation := range self.job.Annotations {
		copied := *annotation
		view.Annotations = append(view.Annotations, &copied)
	}
	return &view
}

func (self *fakeGitCiRun) viewWithLock(repository *fakeGitRepository) *FakeGitCiRun {
	view := self.run
	view.Repository = repository.fullNameWithLock()
	view.Jobs = nil
	for _, id := range slices.Sorted(maps.Keys(self.jobs)) {
		view.Jobs = append(view.Jobs, self.jobs[id].check.viewWithLock())
	}
	return &view
}

// The runs on a branch, a tag or a commit as it stands, in the order they started; every one where ref is empty.
func (self *FakeGitHost) CiRuns(ctx context.Context, fullName string, ref string) ([]*FakeGitCiRun, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	commit := ""
	if ref != "" {
		if commit, err = self.named(ctx, repository, ref); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runs := []*FakeGitCiRun{}
	for _, run := range repository.runs {
		if commit == "" || run.run.Commit == commit {
			runs = append(runs, run.viewWithLock(repository))
		}
	}
	return runs, nil
}

// Waits until every run on ref's commit has ended, and answers them; none where the commit started none.
func (self *FakeGitHost) AwaitCi(ctx context.Context, fullName string, ref string) ([]*FakeGitCiRun, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	runs, err := self.CiRuns(ctx, fullName, ref)
	if err != nil {
		return nil, err
	}
	for _, view := range runs {
		done := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, run := range repository.runs {
				if run.run.Id == view.Id {
					return run.done
				}
			}
			return nil
		}()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, fmt.Errorf("computetest: CI run %q of %s still runs: %w", view.Name, fullName, context.Cause(ctx))
		}
	}
	return self.CiRuns(ctx, fullName, ref)
}

// Starts what a schedule starts, on the default branch.
func (self *FakeGitHost) ScheduleCi(ctx context.Context, fullName string) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	branch := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return repository.args.DefaultBranch
	}()
	commit, err := self.named(ctx, repository, "refs/heads/"+branch)
	if err != nil {
		return err
	}
	return self.startCi(ctx, repository, &fakeGitCiTrigger{event: FakeGitCiSchedule, branch: branch, commit: commit})
}

// Runs a run that has ended again: every job, or only those that did not pass and the ones that need them.
func (self *FakeGitHost) RerunCi(fullName string, runId int64, failedOnly bool) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	if refusal := self.rerun(repository, runId, failedOnly); refusal != nil {
		return refusal
	}
	return nil
}

func (self *FakeGitHost) rerun(repository *fakeGitRepository, runId int64, failedOnly bool) *FakeGitRefusal {
	keep := map[string]bool{}
	run, refusal := func() (*fakeGitCiRun, *FakeGitRefusal) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, run := range repository.runs {
			if run.run.Id != runId {
				continue
			}
			if run.run.Status != FakeGitCiCompleted || run.run.Conclusion == FakeGitCiStartupFailure {
				return nil, fakeGitRefuse(403, "This workflow run cannot be rerun")
			}
			for id, state := range run.jobs {
				keep[id] = failedOnly && state.check.job.Conclusion == FakeGitCiSuccess
			}
			// a job that runs again takes what needs it along
			for range run.jobs {
				for id := range run.jobs {
					named := run.file.Jobs[id]
					if slices.ContainsFunc(fakeGitCiStrings(&named.Needs), func(need string) bool { return !keep[need] }) {
						keep[id] = false
					}
				}
			}
			run.run.Status = FakeGitCiQueued
			return run, nil
		}
		return nil, fakeGitRefuse(404, "Not Found")
	}()
	if refusal != nil {
		return refusal
	}
	self.attempt(repository, run, keep)
	return nil
}

// Posts a status on a commit, as an outside party's service does. state is success, failure, error or pending.
func (self *FakeGitHost) SetStatus(ctx context.Context, fullName string, ref string, status *FakeGitStatus) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	if status == nil {
		return fmt.Errorf("%w: a status", ErrFakeGitArgs)
	}
	commit, err := self.named(ctx, repository, ref)
	if err != nil {
		return err
	}
	if refusal := self.addStatus(repository, commit, status); refusal != nil {
		return refusal
	}
	return nil
}

func (self *FakeGitHost) addStatus(repository *fakeGitRepository, commit string, status *FakeGitStatus) *FakeGitRefusal {
	if !slices.Contains([]string{"success", "failure", "error", "pending"}, status.State) {
		return fakeGitInvalid("Status", "a state of %q", status.State)
	}
	copied := *status
	if copied.Context == "" {
		copied.Context = "default"
	}
	copied.At = self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repository.statuses[commit] = append(repository.statuses[commit], &copied)
	return nil
}

// The current check runs on a commit, in the order they started.
func checksWithLock(repository *fakeGitRepository, commit string) []*fakeGitCheck {
	checks := []*fakeGitCheck{}
	for _, check := range repository.checks {
		if check.commit == commit && !check.old {
			checks = append(checks, check)
		}
	}
	return checks
}

// The latest status of each context on a commit, in the order the contexts first came.
func statusesWithLock(repository *fakeGitRepository, commit string) []*FakeGitStatus {
	latest := []*FakeGitStatus{}
	for _, status := range repository.statuses[commit] {
		if i := slices.IndexFunc(latest, func(other *FakeGitStatus) bool { return other.Context == status.Context }); 0 <= i {
			latest[i] = status
		} else {
			latest = append(latest, status)
		}
	}
	return latest
}

// The required checks a commit hasn't passed. One that was skipped or is neutral passes, as the forges have it.
func (self *FakeGitHost) missingChecks(repository *fakeGitRepository, protection *FakeGitProtection, commit string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	missing := []string{}
	for _, name := range protection.RequiredChecks {
		found, passed := false, true
		for _, check := range checksWithLock(repository, commit) {
			if check.job.Name == name {
				found = true
				passed = passed && slices.Contains([]string{FakeGitCiSuccess, FakeGitCiSkipped, FakeGitCiNeutral}, check.job.Conclusion)
			}
		}
		for _, status := range statusesWithLock(repository, commit) {
			if status.Context == name {
				found = true
				passed = passed && status.State == "success"
			}
		}
		if !found || !passed {
			missing = append(missing, name)
		}
	}
	return missing
}

// How a commit's checks and statuses stand together: "" for none, success, failure, or pending while any runs.
func (self *FakeGitHost) verdictOf(repository *fakeGitRepository, commit string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	verdict := ""
	note := func(next string) {
		if verdict == "" || verdict == FakeGitCiSuccess || next == FakeGitCiFailure {
			verdict = next
		}
	}
	for _, check := range checksWithLock(repository, commit) {
		switch {
		case check.job.Status != FakeGitCiCompleted:
			note("pending")
		case slices.Contains([]string{FakeGitCiSuccess, FakeGitCiSkipped, FakeGitCiNeutral}, check.job.Conclusion):
			note(FakeGitCiSuccess)
		default:
			note(FakeGitCiFailure)
		}
	}
	for _, status := range statusesWithLock(repository, commit) {
		switch status.State {
		case "success", "pending":
			note(status.State)
		default:
			note(FakeGitCiFailure)
		}
	}
	return verdict
}
