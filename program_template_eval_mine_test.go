//go:build !ios_extension && !sidecar_http

// What the eval suite measures and what it measures with: the rules a repository names, and the tasks its own history
// proves (DESIGN-COMPUTE §41.19).
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// The rules of a repository, whole and by their headings, and what a plan can't have.
func TestProgramTemplateEvalRules(t *testing.T) {
	settings := DefaultProgramSettings()
	agents := "Intro.\n\n# Build\nUse make.\n```\n# Testing\n```\n\n## Fast\nmake fast\n\n# Testing\nRun the tests.\n"
	files := map[string]string{"AGENTS.md": agents, "CLAUDE.md": "AGENTS.md", "web/CLAUDE.md": "Use tabs.\n", ".agents/skills/x/SKILL.md": "Do x.\n", ".cursor/rules/go.mdc": "gofmt\n",
		"README.md": "not a rule\n", "docs/AGENTS.md": "\n"}
	names := func(choice *templateEvalChoice) []string {
		found := []string{}
		for _, rule := range choice.rules {
			found = append(found, rule.name())
		}
		return found
	}
	// a link is measured where it leads, and an empty file isn't a rule
	choice := templateEvalRules(files, settings)
	if got := names(choice); !slices.Equal(got, []string{".agents/skills/x/SKILL.md", ".cursor/rules/go.mdc", "AGENTS.md", "web/CLAUDE.md"}) || choice.rewordings != 1 || len(choice.tasks) != 0 ||
		len(choice.left) != 1 || !strings.HasPrefix(choice.left[0], "docs/AGENTS.md: ") {
		t.Fatalf("the repository's rules are %q, left %q", got, choice.left)
	}
	files[templateEvalPlanPath] = "// what Dana chose\nrule AGENTS.md#Testing\nrule AGENTS.md#Build\nrule AGENTS.md#Testing\nrule AGENTS.md#Nothing\nrule README.md\nrule ../AGENTS.md\ntask ABCDEF1234\nrewordings 2\nrewordings 9\n"
	choice = templateEvalRules(files, settings)
	if got := names(choice); !slices.Equal(got, []string{"AGENTS.md#Testing", "AGENTS.md#Build"}) || choice.rewordings != 2 || !choice.tasks["abcdef1234"] || len(choice.left) != 4 {
		t.Fatalf("the plan names %q with %d rewordings, tasks %v, left %q", got, choice.rewordings, choice.tasks, choice.left)
	}
	tests, build := &choice.rules[0], &choice.rules[1]
	if tests.text != "# Testing\nRun the tests.\n" || build.text != "# Build\nUse make.\n```\n# Testing\n```\n\n## Fast\nmake fast\n\n" {
		t.Fatalf("the parts read %q and %q", tests.text, build.text)
	}
	if whole, stands := tests.with(tests.text); whole != agents || !stands {
		t.Fatalf("a part in its own place gives %q", whole)
	}
	if whole, stands := tests.with(""); whole != strings.TrimSuffix(agents, tests.text) || !stands {
		t.Fatalf("a part's removal gives %q", whole)
	}
	if whole, _ := build.with("# Build\nmake"); !strings.Contains(whole, "# Build\nmake\n# Testing") {
		t.Fatalf("another text runs into the next heading: %q", whole)
	}
	alone := &templateEvalRule{path: "AGENTS.md", text: agents}
	if _, stands := alone.with(""); stands {
		t.Fatal("a removed file stands")
	}
	if tests.file() == build.file() || !templatePath(templateEvalFolder+tests.file()) {
		t.Fatalf("two rules' reports are %q and %q", tests.file(), build.file())
	}
	if _, _, _, found := templateEvalSection("# A\n# A\n", "A"); found {
		t.Fatal("one of two headings was taken")
	}
	short := DefaultProgramSettings()
	short.TemplateEval.RuleMaxCount = 1
	if choice := templateEvalRules(files, short); len(choice.rules) != 1 || !strings.Contains(strings.Join(choice.left, "\n"), "AGENTS.md#Build: past the 1 rules one program measures") {
		t.Fatalf("past the limit: %+v", choice)
	}
}

// The suites of a repository whose tests are its files under tests/, each "want <file> <text>", and what was run.
type templateEvalTestSource struct {
	repository *templateTestRepository
	t          *testing.T
	runs       int
	fail       error
	// The modes each tree was run with, by the tree's own tests.
	modes []templateEvalModes
}

// The files at commit.
func (self *templateEvalTestSource) EvalTree(ctx context.Context, commit string) (map[string]string, error) {
	files, _ := self.repository.read(self.t, commit)
	return files, nil
}

// Counts the run, and reads each suite's result off the tree.
func (self *templateEvalTestSource) EvalSuites(ctx context.Context, modes templateEvalModes, tree map[string]string) (map[string]bool, error) {
	self.runs++
	self.modes = append(self.modes, modes)
	return templateEvalTestSuites(tree), self.fail
}

// See templateEvalTestSource.
func templateEvalTestSuites(tree map[string]string) map[string]bool {
	tests := map[string]bool{}
	for name, text := range tree {
		if want, ok := strings.CutPrefix(text, "want "); ok && templateTestFile(name) {
			file, held, _ := strings.Cut(strings.TrimSpace(want), " ")
			tests[name] = strings.Contains(tree[file], held)
		}
	}
	return tests
}

// Merges, squashes and plain commits on main, newest last, each a day apart.
func templateEvalTestHistory(t *testing.T, repository *templateTestRepository) (string, map[string]string) {
	t.Helper()
	files := map[string]string{"go.mod": "module acme\n", "api/a.go": "one\n", "api/a_test.go": "want api/a.go one\n"}
	commits := map[string]string{}
	last := repository.commitOn(t, 0, "start\n", files, "")
	add := func(name, message string, change map[string]string) {
		files = maps.Clone(files)
		for path, text := range change {
			if text == "" {
				delete(files, path)
			} else {
				files[path] = text
			}
		}
		last = repository.commitOn(t, int64(len(commits)+1), message, files, last)
		commits[name] = last
	}
	add("good", "Read the second value (#1)\n\nThe reader stops after one value and should read two.\n\nCo-authored-by: Ana <ana@example.com>\n", map[string]string{"api/a.go": "one two\n", "api/b_test.go": "want api/a.go two\n"})
	add("untested", "Write the third value (#2)\n\nIt is needed by the page.\n", map[string]string{"api/a.go": "one two three\n"})
	add("unshown", "Name the values better (#3)\n\nA test that passed before it too.\n", map[string]string{"api/c.go": "c\n", "api/c_test.go": "want api/a.go one\n"})
	add("unmerged", "a commit of its own with a test that shows it\n", map[string]string{"web/d.go": "four\n", "web/d_test.go": "want web/d.go four\n"})
	add("terse", "Five (#5)\n", map[string]string{"web/e.go": "five\n", "web/e_test.go": "want web/e.go five\n"})
	add("late", "Drop the page's old name (#6)\n\nThe page keeps the new name alone.\n", map[string]string{"web/d.go": "new\n", "web/d_test.go": "", "web/name_test.go": "want web/d.go new\n"})
	return last, commits
}

// A task is a merged pull request with a description whose own test fails or is missing before it, newest first. What
// the person names is held to the same proof.
func TestProgramTemplateEvalTasks(t *testing.T) {
	repository := newTemplateTestRepository()
	base, commits := templateEvalTestHistory(t, repository)
	source := &templateEvalTestSource{repository: repository, t: t}
	settings := DefaultProgramTemplateEvalSettings()
	tasks, left, err := repository.history().evalTasks(t.Context(), base, map[string]bool{commits["unmerged"][:12]: true, commits["untested"]: true, "0123456789": true}, source, settings)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, task := range tasks {
		names = append(names, fmt.Sprintf("%s in %s, asked %t", strings.TrimPrefix(task.task.Name, task.commit[:10]+" "), task.task.Module, task.manual))
	}
	if !slices.Equal(names, []string{"Drop the page's old name in web, asked false", "a commit of its own with a test that shows it in web, asked true", "Read the second value in api, asked false"}) {
		t.Fatalf("the tasks are %q", names)
	}
	if len(left) != 2 || !strings.Contains(left[0], commits["untested"][:10]) || !strings.Contains(left[1], "0123456789") {
		t.Fatalf("left out %q", left)
	}
	first, last := tasks[0], tasks[2]
	if last.text != "Read the second value\n\nThe reader stops after one value and should read two." || last.task.BaseCommit == base || !maps.Equal(last.tests, map[string]string{"api/b_test.go": "want api/a.go two\n"}) {
		t.Fatalf("the oldest task is %+v", last)
	}
	for _, task := range tasks {
		if strings.Contains(task.text+task.task.Name, "_test") || strings.Contains(task.text, "want ") {
			t.Fatalf("the task tells of its tests: %q", task.text)
		}
	}
	if !slices.Equal(first.removed, []string{"web/d_test.go"}) {
		t.Fatalf("the newest task's removed tests are %q", first.removed)
	}
	// the merged tests alone grade: the agent's own can neither pass nor fail its work
	start, _ := repository.read(t, last.task.BaseCommit)
	for name, row := range map[string]struct {
		change map[string]string
		passed bool
	}{
		"nothing":            {change: map[string]string{}},
		"the change":         {change: map[string]string{"api/a.go": "two one\n"}, passed: true},
		"its own test alone": {change: map[string]string{"api/b_test.go": "want api/a.go one\n"}},
		"a broken test":      {change: map[string]string{"api/a.go": "one two\n", "api/mine_test.go": "want api/a.go nine\n"}, passed: true},
		"an old test gone":   {change: map[string]string{"api/a.go": "two\n", "api/a_test.go": "want api/a.go two\n"}},
	} {
		tree := maps.Clone(start)
		maps.Copy(tree, row.change)
		if passed, err := last.grade(t.Context(), source, tree); err != nil || passed != row.passed {
			t.Errorf("%s: graded %t: %v", name, passed, err)
		}
	}
	// a suite that can't run at all is no task's fault, and nothing is mined from it
	source.fail = errors.New("no container")
	if _, _, err := repository.history().evalTasks(t.Context(), base, nil, source, settings); !errors.Is(err, source.fail) {
		t.Fatalf("a container that is gone reads as %v", err)
	}
	if _, _, err := (&templateHistory{settings: DefaultProgramSettings()}).evalTasks(t.Context(), base, nil, source, settings); templateEvalProblem(err) == "" {
		t.Fatalf("a repository without a history reads as %v", err)
	}
}

// Each tree runs with the modes of its own commit, the merged tests with their own over the base's, though another
// commit was read since. A link in a pull request, or another repository's commit, is no text of it.
func TestProgramTemplateEvalTaskModes(t *testing.T) {
	repository := newTemplateTestRepository()
	files := map[string]string{"go.mod": "module acme\n", "api/a.go": "one\n", "run.sh": "make\n"}
	base := repository.commitOn(t, 0, "start\n", files, "")
	files = maps.Clone(files)
	files["api/a.go"], files["tests/run.sh"], files["tests/plain.txt"] = "one two\n", "want api/a.go two\n", "notes\n"
	merged := repository.commitOn(t, 1, "Read the second value (#1)\n\nThe reader stops after one value.\n", files, base)
	source := &templateEvalTestSource{repository: repository, t: t}
	tasks, _, err := repository.history().evalTasks(t.Context(), merged, nil, source, DefaultProgramTemplateEvalSettings())
	if err != nil || len(tasks) != 1 {
		t.Fatalf("mined %d tasks: %v", len(tasks), err)
	}
	tests := map[string]bool{"tests/run.sh": true, "tests/plain.txt": false}
	if len(source.modes) != 2 || source.modes[0].commit != merged || len(source.modes[0].tests) != 0 || source.modes[1].commit != base || !maps.Equal(source.modes[1].tests, tests) {
		t.Fatalf("the proof ran with %+v", source.modes)
	}
	if _, err := tasks[0].grade(t.Context(), source, map[string]string{"api/a.go": "two\n"}); err != nil || source.modes[2].commit != base || !maps.Equal(source.modes[2].tests, tests) {
		t.Fatalf("the grade ran with %+v: %v", source.modes, err)
	}
	// the merged tests' modes stand over what the base has there, and the base's own are left as they are
	stood := &programTemplateTree{entries: map[string]EvsGitRawEntry{"run.sh": {CanonMode: EvsGitModeExecutable}, "tests/plain.txt": {CanonMode: EvsGitModeExecutable}}}
	laid := stood.withTests(tests)
	if laid.entries["run.sh"].CanonMode != EvsGitModeExecutable || laid.entries["tests/run.sh"].CanonMode != EvsGitModeExecutable || laid.entries["tests/plain.txt"].CanonMode != EvsGitModeFile ||
		len(stood.entries) != 2 || stood.entries["tests/plain.txt"].CanonMode != EvsGitModeExecutable {
		t.Fatalf("the tests are laid as %+v over %+v", laid.entries, stood.entries)
	}
	if laid := (&programTemplateTree{}).withTests(tests); len(laid.entries) != 2 {
		t.Fatalf("over an empty tree they are %+v", laid.entries)
	}
}

// A link holds no text, so a commit that takes one away or points it elsewhere changed no file that a task could be read
// from, though what the link named reads as one.
func TestTemplateHistoryReadsNoLinkThatStood(t *testing.T) {
	repository := newTemplateTestRepository()
	commit := func(day int64, parent string, entries ...EvsGitTreeEntry) string {
		t.Helper()
		content, err := (&EvsGitTree{Entries: entries}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := EvsGitCommitDecode(repository.objects[repository.commitOn(t, day, "work\n", map[string]string{"a.go": "one\n"}, parent)].content)
		if err != nil {
			t.Fatal(err)
		}
		decoded.TreeOid = repository.add(evsGitTreeKind, content)
		if content, err = decoded.Encode(); err != nil {
			t.Fatal(err)
		}
		return repository.add(evsGitCommitKind, content).String()
	}
	entry := func(mode uint32, name, text string) EvsGitTreeEntry {
		return EvsGitTreeEntry{Mode: mode, Name: []byte(name), Oid: repository.add(evsGitBlobKind, []byte(text))}
	}
	base := commit(0, "", entry(EvsGitModeFile, "a.go", "one\n"), entry(EvsGitModeSymlink, "docs", "a.go"), entry(EvsGitModeSymlink, "gone", "a.go"))
	head := commit(1, base, entry(EvsGitModeFile, "a.go", "two\n"), entry(EvsGitModeSymlink, "docs", "b.go"))
	var files []templateHistoryFile
	if err := repository.history().walk(t.Context(), head, 0, func(commit *templateHistoryCommit) (bool, error) {
		files = commit.files
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].path != "a.go" || files[0].before != "one\n" || files[0].after != "two\n" {
		t.Fatalf("the commit changed %+v", files)
	}
}

// A rule's name stands in the record and in what the person is asked, so one that shows as something else isn't measured.
func TestProgramTemplateEvalRuleName(t *testing.T) {
	files := map[string]string{"AGENTS.md": "# Build\nmake\n# Te\u202est\nmake test\n", templateEvalPlanPath: "rule AGENTS.md#Build\nrule AGENTS.md#Te\u202est\n"}
	choice := templateEvalRules(files, DefaultProgramSettings())
	if len(choice.rules) != 1 || choice.rules[0].name() != "AGENTS.md#Build" || !strings.Contains(strings.Join(choice.left, "\n"), "characters that don't show") {
		t.Fatalf("the rules are %+v, left %q", choice.rules, choice.left)
	}
}

// As many are mined as the settings say and no more, and what is older than the settings allow isn't read.
func TestProgramTemplateEvalTasksEnd(t *testing.T) {
	repository := newTemplateTestRepository()
	files, last := map[string]string{"go.mod": "module acme\n"}, ""
	last = repository.commitOn(t, 0, "start\n", files, "")
	for i := range int64(45) {
		files = maps.Clone(files)
		files[fmt.Sprintf("m%d/a.go", i)] = fmt.Sprintf("value %d\n", i)
		files[fmt.Sprintf("m%d/a_test.go", i)] = fmt.Sprintf("want m%d/a.go value\n", i)
		last = repository.commitOn(t, i+1, fmt.Sprintf("Add the value %d of the module (#%d)\n", i, i), files, last)
	}
	source := &templateEvalTestSource{repository: repository, t: t}
	settings := DefaultProgramTemplateEvalSettings()
	tasks, left, err := repository.history().evalTasks(t.Context(), last, nil, source, settings)
	if err != nil || len(tasks) != settings.TaskMaxCount || len(left) != 0 || source.runs != 2*settings.TaskMaxCount || tasks[0].commit != last {
		t.Fatalf("mined %d tasks with %d runs, left %q: %v", len(tasks), source.runs, left, err)
	}
	settings.TaskMaxCount = 3
	if tasks, _, err := repository.history().evalTasks(t.Context(), last, nil, source, settings); err != nil || len(tasks) != 3 {
		t.Fatalf("three allowed and %d mined: %v", len(tasks), err)
	}
	settings.TaskMaxCount = 40
	settings.HistoryMaxAge = 10 * 24 * 3600 * 1e9
	if tasks, _, err := repository.history().evalTasks(t.Context(), last, nil, source, settings); err != nil || len(tasks) != 11 {
		t.Fatalf("ten days hold %d tasks: %v", len(tasks), err)
	}
}
