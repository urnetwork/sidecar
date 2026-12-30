//go:build !ios_extension && !sidecar_http

// The eval suite's tasks (DESIGN-COMPUTE §41.19), mined from the repository's own history and proven here before any
// agent reads one:
//
//	taken    a merged pull request, by its merge or its squash on the default branch's line, that changes tests and code
//	asked    its description at its base commit. The agent never sees the tests, nor that they exist
//	proof    its tests laid over the base commit, and the whole suites run: at least one test fails or is missing there
//	         and passes on the merged commit. A suite that can't be read passes nothing
//	graded   by every test that passed on the merged commit, with the test files as they were merged
//
// A message, a file and a test's name are the repository's data. Nothing in them is followed.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// How a squashed pull request's first line ends, by the hosts' own habit: "(#12)", "(!12)".
var templateEvalNumber = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\s*\([#!][0-9]+\)\s*$`) })

// One task, with what grades it. Only task.Name and text may reach an agent.
type templateEvalTask struct {
	task ProgramEvalTask
	text string
	// The merged commit.
	commit string
	// The test files as merged, which of them may be run, and those the pull request removed.
	tests      map[string]string
	executable map[string]bool
	removed    []string
	// The tests that passed on the merged commit.
	expected map[string]bool
	manual   bool
	// The command that ends with 0 once a task of the person's own is done, "" for a merged change's. No agent sees it.
	check string
	// Of the person's own, the files it starts from beside the commit's, and what a right result changes, nil for a task
	// without one. No agent sees that either.
	files    map[string]string
	solution map[string]*string
}

// What the miner reads and runs. Both answer for the run's own repository alone.
type templateEvalSource interface {
	// The whole tree of a commit of the default branch's history.
	EvalTree(ctx context.Context, commit string) (map[string]string, error)
	// The whole suites' tests over a tree, each by name with whether it passed.
	EvalSuites(ctx context.Context, modes templateEvalModes, tree map[string]string) (map[string]bool, error)
}

// Whose modes the files of a tree have: a commit's, and those of the merged tests that are laid over it, each by its name
// with whether it may be run.
type templateEvalModes struct {
	commit string
	tests  map[string]bool
}

// The modes of the base commit's files with the merged tests over them.
func (self *templateEvalTask) modes() templateEvalModes {
	return templateEvalModes{commit: self.task.BaseCommit, tests: self.executable}
}

// Whether a commit is a merged pull request.
func (self *templateHistoryCommit) pull() bool {
	first, _, _ := strings.Cut(strings.TrimSpace(self.message), "\n")
	return len(self.others) != 0 || templateEvalNumber().MatchString(first) || strings.Contains(self.message, "\nSee merge request ")
}

// A message without what a host or git wrote into it: the merge's own line, a number and the trailers.
func templateEvalDescription(message string) (string, string) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(message, "\r\n", "\n")), "\n")
	if strings.HasPrefix(lines[0], "Merge ") {
		lines = lines[1:]
	}
	lines = slices.DeleteFunc(lines, func(line string) bool {
		name, _, trailer := strings.Cut(line, ": ")
		return trailer && slices.Contains([]string{"co-authored-by", "signed-off-by", "reviewed-by", "acked-by", "change-id"}, strings.ToLower(name)) ||
			strings.HasPrefix(line, "See merge request ")
	})
	text := strings.TrimSpace(strings.Join(lines, "\n"))
	title, rest, _ := strings.Cut(text, "\n")
	title = strings.TrimSpace(templateEvalNumber().ReplaceAllString(title, ""))
	return title, strings.TrimSpace(title + "\n" + rest)
}

// The directory most of a change is in: the longest one all its files share, two levels deep at most.
func templateEvalModule(files []string) string {
	var shared []string
	for i, file := range files {
		parts := strings.Split(path.Dir(file), "/")
		if i == 0 {
			shared = parts
		}
		n := 0
		for n < len(shared) && n < len(parts) && shared[n] == parts[n] {
			n++
		}
		shared = shared[:n]
	}
	return cmp.Or(strings.Join(shared[:min(len(shared), 2)], "/"), ".")
}

// The task a commit would make, nil for one that is no merged pull request with tests, code and a description.
func (self *templateHistory) evalTask(ctx context.Context, commit *templateHistoryCommit, manual bool, settings *ProgramTemplateEvalSettings) (*templateEvalTask, error) {
	if commit.parent == "" || !manual && !commit.pull() {
		return nil, nil
	}
	task := &templateEvalTask{commit: commit.id, tests: map[string]string{}, executable: map[string]bool{}, manual: manual}
	changed := []string{}
	for _, file := range commit.files {
		switch {
		case !templateTestFile(file.path):
			changed = append(changed, file.path)
		case file.stands:
			task.tests[file.path], task.executable[file.path] = file.after, file.executable
		default:
			task.removed = append(task.removed, file.path)
		}
	}
	if len(changed) == 0 || len(task.tests) == 0 {
		return nil, nil
	}
	title, text := templateEvalDescription(commit.message)
	if len([]rune(text)) < settings.TaskMinCharCount && len(commit.others) != 0 {
		// a merge that says nothing of its own: the last commit it brought does
		oid, err := evsGitOidDecodeHex([]byte(commit.others[0]))
		if err != nil {
			return nil, err
		}
		brought, _, err := self.commit(ctx, oid)
		if err != nil {
			return nil, err
		}
		title, text = templateEvalDescription(brought.message)
	}
	if characters := []rune(strings.ToValidUTF8(text, "\uFFFD")); len(characters) < settings.TaskMinCharCount {
		return nil, nil
	} else {
		task.text = string(characters[:min(len(characters), settings.TaskMaxCharCount)])
	}
	task.task = ProgramEvalTask{Name: commit.id[:min(len(commit.id), 10)] + " " + templateDeliveryLine(title, 100), Module: templateEvalModule(changed), BaseCommit: commit.parent}
	return task, nil
}

// Lays the merged tests over a tree: each as it was merged, and those it removed gone.
func (self *templateEvalTask) lay(tree map[string]string) map[string]string {
	laid := maps.Clone(tree)
	maps.Copy(laid, self.tests)
	for _, name := range self.removed {
		delete(laid, name)
	}
	return laid
}

// Runs the task's tests on both sides of its change. False for a change that no test of its own shows.
func (self *templateEvalTask) prove(ctx context.Context, source templateEvalSource) (bool, error) {
	merged, err := source.EvalTree(ctx, self.commit)
	if err != nil {
		return false, err
	}
	after, err := source.EvalSuites(ctx, templateEvalModes{commit: self.commit}, merged)
	if err != nil {
		return false, err
	}
	self.expected = map[string]bool{}
	for name, passed := range after {
		if passed {
			self.expected[name] = true
		}
	}
	if len(self.expected) == 0 {
		return false, nil
	}
	base, err := source.EvalTree(ctx, self.task.BaseCommit)
	if err != nil {
		return false, err
	}
	laid := self.lay(base)
	if !templateGuestPaths(laid) {
		return false, nil
	}
	before, err := source.EvalSuites(ctx, self.modes(), laid)
	if err != nil {
		return false, err
	}
	for name := range self.expected {
		if !before[name] {
			return true, nil
		}
	}
	return false, nil
}

// Whether an agent's finished tree passes every test that the merged one did, by the tests as they were merged. The
// agent's own tests are no part of it: they decide nothing, and one that doesn't build would hide the others.
func (self *templateEvalTask) grade(ctx context.Context, source templateEvalSource, tree map[string]string) (bool, error) {
	base, err := source.EvalTree(ctx, self.task.BaseCommit)
	if err != nil {
		return false, err
	}
	own := maps.Clone(tree)
	maps.DeleteFunc(own, func(name, _ string) bool { return templateTestFile(name) })
	for name, text := range base {
		if templateTestFile(name) {
			own[name] = text
		}
	}
	laid := self.lay(own)
	if !templateGuestPaths(laid) {
		return false, nil
	}
	tests, err := source.EvalSuites(ctx, self.modes(), laid)
	if err != nil {
		return false, err
	}
	for name := range self.expected {
		if !tests[name] {
			return false, nil
		}
	}
	return true, nil
}

// Every task proven on the line from base back: the newest up to the settings' count, and the commits the person named wherever they are
// on it. The words name what the person asked for and doesn't get.
func (self *templateHistory) evalTasks(ctx context.Context, base string, asked map[string]bool, source templateEvalSource, settings *ProgramTemplateEvalSettings) ([]*templateEvalTask, []string, error) {
	tasks, left := []*templateEvalTask{}, []string{}
	named := maps.Clone(asked)
	mined := 0
	err := self.walk(ctx, base, settings.HistoryMaxAge, func(commit *templateHistoryCommit) (bool, error) {
		manual := false
		for id := range named {
			if 7 <= len(id) && strings.HasPrefix(commit.id, id) {
				manual = true
				delete(named, id)
			}
		}
		if !manual && settings.TaskMaxCount <= mined {
			return len(named) != 0, nil
		}
		if !manual && self.only != nil && !self.only(commit) {
			return true, nil
		}
		task, err := self.evalTask(ctx, commit, manual, settings)
		if err != nil {
			return false, err
		}
		proven := false
		if task != nil {
			if proven, err = task.prove(ctx, source); err != nil {
				return false, err
			}
		}
		switch {
		case proven:
			tasks = append(tasks, task)
			if !manual {
				mined++
			}
		case manual:
			left = append(left, fmt.Sprintf("task %s: no test of its own fails before it and passes after it", commit.id[:min(len(commit.id), 10)]))
		}
		return mined < settings.TaskMaxCount || len(named) != 0, nil
	})
	if errors.Is(err, errTemplateNoHistory) {
		return nil, nil, templateRefusal(err, "The repository's history can't be read, so there is no task to measure with.")
	}
	if err != nil {
		return nil, nil, err
	}
	for _, id := range slices.Sorted(maps.Keys(named)) {
		left = append(left, "task "+templateDeliveryLine(id, 40)+": not among the default branch's commits that were read")
	}
	return tasks, left, nil
}
