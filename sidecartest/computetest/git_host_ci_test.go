//go:build !js

package computetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// A gate in the shape the sidecar installs (§41.15): jobs that may be skipped, and one that always runs and says how
// they went.
const testGitWorkflow = `name: Checks
on:
  push:
    branches: [main]
  pull_request:
    paths-ignore: ["docs/**"]
  schedule:
    - cron: "0 3 * * *"
jobs:
  build:
    name: Build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: go build ./...
  test:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - run: go test ./...
  ur-gate:
    needs: [build, test]
    if: always()
    runs-on: ubuntu-latest
    steps:
      - run: ./gate
`

// The conclusions of a run's jobs by id.
func testGitConclusions(run *FakeGitCiRun) map[string]string {
	conclusions := map[string]string{}
	for _, job := range run.Jobs {
		conclusions[job.Job] = job.Conclusion
	}
	return conclusions
}

// A pull request's CI, through the API as a client reads it: a red gate holds the merge where the branch requires it, a
// skipped required check would not, the log and its notes say why, and the run made again turns it green.
func TestFakeGitHostCi(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: map[string]string{".github/workflows/checks.yml": testGitWorkflow, "main.go": "package main\n"}})
	host.ScriptCi(testGitApp, "Build", func(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error) {
		if job.Attempt == 1 {
			changed, err := job.Changed(ctx)
			if err != nil {
				return nil, err
			}
			return &FakeGitCiResult{Conclusion: FakeGitCiFailure, Log: "broken: " + strings.Join(changed, " ") + "\n", Title: "Broken", Annotations: []*FakeGitAnnotation{{Path: "broken.go", StartLine: 3, Level: "failure", Message: "undefined: x"}}}, nil
		}
		dir := t.TempDir()
		if err := job.Checkout(ctx, dir); err != nil {
			return nil, err
		}
		body, err := os.ReadFile(filepath.Join(dir, "broken.go"))
		return &FakeGitCiResult{Log: string(body)}, err
	})
	host.ScriptCi(testGitApp, "test", FakeGitCiAnswer(&FakeGitCiResult{}))
	host.ScriptCi(testGitApp, "ur-gate", FakeGitCiGate)
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredChecks: []string{"ur-gate"}, EnforceAdmins: true}); err != nil {
		t.Fatal(err)
	}
	dana := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Scopes: []string{"repo"}})
	client := newTestGitClient(t, host, dana)
	client.git("", "clone", "--quiet", host.CloneUrl(testGitApp), "app")
	head := client.commit("app", "Break it", map[string]string{"broken.go": "package main\n\nvar a = x\n"})
	client.git("app", "push", "--quiet", "origin", "HEAD:refs/heads/broken")
	pull, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: "Break it", Head: "broken"})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := host.AwaitCi(t.Context(), testGitApp, head)
	if err != nil || len(runs) != 1 || runs[0].Event != FakeGitCiPullRequest || runs[0].Pull != pull.Number || runs[0].Conclusion != FakeGitCiFailure {
		t.Fatalf("%+v %v", runs, err)
	}
	if got := testGitConclusions(runs[0]); got["build"] != FakeGitCiFailure || got["test"] != FakeGitCiSkipped || got["ur-gate"] != FakeGitCiFailure {
		t.Fatal(got)
	}
	checks := struct {
		Total int `json:"total_count"`
		Runs  []struct {
			Id         int64  `json:"id"`
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
			Output     struct {
				Title string `json:"title"`
				Count int    `json:"annotations_count"`
			} `json:"output"`
		} `json:"check_runs"`
	}{}
	testGitApi(t, host, dana, "GET", testGitGithubRepo+"/commits/"+head+"/check-runs", nil, &checks)
	i := slices.IndexFunc(checks.Runs, func(run struct {
		Id         int64  `json:"id"`
		Name       string `json:"name"`
		Conclusion string `json:"conclusion"`
		Output     struct {
			Title string `json:"title"`
			Count int    `json:"annotations_count"`
		} `json:"output"`
	}) bool {
		return run.Name == "Build"
	})
	if checks.Total != 3 || i < 0 || checks.Runs[i].Conclusion != "failure" || checks.Runs[i].Output.Count != 1 {
		t.Fatalf("%+v", checks)
	}
	annotations := []map[string]any{}
	testGitApi(t, host, dana, "GET", fmt.Sprintf("%s/check-runs/%d/annotations", testGitGithubRepo, checks.Runs[i].Id), nil, &annotations)
	if len(annotations) != 1 || annotations[0]["path"] != "broken.go" || annotations[0]["start_line"] != 3.0 || annotations[0]["end_line"] != 3.0 {
		t.Fatal(annotations)
	}
	response := testGitApi(t, host, dana, "GET", fmt.Sprintf("%s/actions/jobs/%d/logs", testGitGithubRepo, checks.Runs[i].Id), nil, nil)
	if log, _ := io.ReadAll(response.Body); string(log) != "broken: broken.go\n" {
		t.Fatal(string(log))
	}
	answer := &testGitPullAnswer{}
	address := fmt.Sprintf("%s/pulls/%d", testGitGithubRepo, pull.Number)
	testGitApi(t, host, dana, "GET", address, nil, answer)
	if answer.MergeableState != "blocked" || !*answer.Mergeable {
		t.Fatalf("%+v", answer)
	}
	refused := map[string]any{}
	if response := testGitApi(t, host, dana, "PUT", address+"/merge", nil, &refused); response.StatusCode != 405 || refused["message"] != `Required status check "ur-gate" is expected.` {
		t.Fatal(response.StatusCode, refused)
	}
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredChecks: []string{"Build", "test", "ur-gate"}, EnforceAdmins: true}); err != nil {
		t.Fatal(err)
	}
	if testGitApi(t, host, dana, "PUT", address+"/merge", nil, &refused); refused["message"] != "2 of 3 required status checks are expected." {
		t.Fatal(refused)
	}
	// a skipped required check passes, which is why a gate says so itself
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredChecks: []string{"test"}, EnforceAdmins: true}); err != nil {
		t.Fatal(err)
	}
	testGitApi(t, host, dana, "GET", address, nil, answer)
	if answer.MergeableState != "unstable" {
		t.Fatalf("%+v", answer)
	}
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredChecks: []string{"ur-gate"}, EnforceAdmins: true}); err != nil {
		t.Fatal(err)
	}
	if response := testGitApi(t, host, dana, "POST", fmt.Sprintf("%s/actions/runs/%d/rerun-failed-jobs", testGitGithubRepo, runs[0].Id), nil, nil); response.StatusCode != 201 {
		t.Fatal(response.StatusCode)
	}
	runs, err = host.AwaitCi(t.Context(), testGitApp, head)
	if err != nil || runs[0].Attempt != 2 || runs[0].Conclusion != FakeGitCiSuccess || runs[0].Jobs[0].Log != "package main\n\nvar a = x\n" {
		t.Fatalf("%+v %v", runs[0], err)
	}
	testGitApi(t, host, dana, "GET", address, nil, answer)
	if answer.MergeableState != "clean" {
		t.Fatalf("%+v", answer)
	}
	commit, err := host.MergePull(t.Context(), &FakeGitMergeArgs{Repository: testGitApp, Number: pull.Number, Login: testGitDana})
	if err != nil {
		t.Fatal(err)
	}
	// main's own push starts its run, and a schedule another
	if err := host.ScheduleCi(t.Context(), testGitApp); err != nil {
		t.Fatal(err)
	}
	runs, err = host.AwaitCi(t.Context(), testGitApp, commit)
	if err != nil || len(runs) != 2 || runs[0].Event != FakeGitCiPush || runs[1].Event != FakeGitCiSchedule {
		t.Fatalf("%+v %v", runs, err)
	}
	checkTestGitHost(t, host)
}

// What starts no run: a filter that keeps a change out, [skip ci], and a history; and a job nobody scripted, which
// fails, says so in its log and is named by Err.
func TestFakeGitHostCiTriggers(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: map[string]string{".github/workflows/checks.yml": testGitWorkflow}})
	host.ScriptCi("", "", FakeGitCiAnswer(&FakeGitCiResult{}))
	for i, change := range []struct {
		message string
		file    string
		count   int
	}{
		{message: "Code", file: "main.go", count: 1},
		{message: "Docs", file: "docs/deep/a.md"},
		{message: "Code [skip ci]", file: "main.go"},
	} {
		branch := fmt.Sprint("change-", i)
		commit, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Branch: branch, Message: change.message, Files: map[string]string{change.file: branch}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: branch, Head: branch}); err != nil {
			t.Fatal(err)
		}
		runs, err := host.AwaitCi(t.Context(), testGitApp, commit)
		if err != nil || len(runs) != change.count {
			t.Fatal(change, len(runs), err)
		}
	}
	for i := range 3 {
		merged, err := host.AddMergedPull(t.Context(), &FakeGitMergedPullArgs{Repository: testGitApp, Author: testGitMarc, MergedBy: testGitDana, Title: fmt.Sprint("Past ", i), Branch: fmt.Sprint("past-", i), Files: map[string]string{fmt.Sprint(i, "_test.go"): "package main\n"}})
		if err != nil || !merged.Merged || merged.MergedBy != testGitDana {
			t.Fatal(merged, err)
		}
	}
	if runs, err := host.CiRuns(t.Context(), testGitApp, "main"); err != nil || len(runs) != 0 {
		t.Fatal(runs, err)
	}
	checkTestGitHost(t, host)

	unscripted := newTestGitHost(t, nil)
	addTestGitApp(t, unscripted, &FakeGitRepositoryArgs{Files: map[string]string{".github/workflows/checks.yml": testGitWorkflow}})
	addTestGitBranch(t, unscripted, testGitDana, "main", map[string]string{"main.go": "package main\n"})
	runs, err := unscripted.AwaitCi(t.Context(), testGitApp, "main")
	if err != nil || len(runs) != 1 || runs[0].Conclusion != FakeGitCiFailure {
		t.Fatal(runs, err)
	}
	if err := unscripted.Err(); !errors.Is(err, ErrFakeGitUnscripted) || !strings.Contains(err.Error(), `CI job "Build" of .github/workflows/checks.yml in acme/app`) {
		t.Fatal(err)
	}
}

// A job in progress is one its script holds; the host's Close ends it.
func TestFakeGitHostCiInProgress(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: map[string]string{".forgejo/workflows/checks.yml": "on: push\njobs:\n  slow:\n    steps: []\n"}})
	started := make(chan struct{})
	ended := make(chan struct{})
	host.ScriptCi("", "slow", func(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error) {
		close(started)
		<-ctx.Done()
		close(ended)
		return nil, ctx.Err()
	})
	head := addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "a\n"})
	<-started
	status := map[string]any{}
	testGitApi(t, host, "", "GET", testGitForgejoRepo+"/commits/"+head+"/status", nil, &status)
	if status["state"] != "pending" {
		t.Fatal(status)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := host.AwaitCi(canceled, testGitApp, head); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	host.Close()
	<-ended
	checkTestGitHost(t, host)
}

// A generated workflow run for what it does (§41.15): its steps in a shell on the pull request's own tree, the base
// known, its notes on the lines they name, and a gate that reads its need's result.
func TestFakeGitHostCiShell(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: map[string]string{"main.go": "package main\n", ".github/workflows/ur-ci-gate.yml": `name: ur-ci-gate
on:
  pull_request:
  push:
  schedule:
    - cron: '0 6 * * 1'
env:
  DO_NOT_TRACK: "1"
jobs:
  checks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - run: |
          set -euo pipefail
          test "$DO_NOT_TRACK" = 1
          changed=$(git diff --name-only "origin/$GITHUB_BASE_REF"...HEAD)
          for file in $changed; do
            if grep -n TODO "$file"; then echo "::error file=$file,line=1,title=todo::left to do"; exit 3; fi
          done
      - if: always()
        run: echo "after"
  ur-gate:
    if: always()
    needs: [checks]
    runs-on: ubuntu-latest
    steps:
      - run: test "${{ needs.checks.result }}" = success
`}})
	host.ScriptCi("", "", FakeGitCiShell(nil))
	addTestGitBranch(t, host, testGitDana, "work", map[string]string{"later.go": "// TODO\n"})
	if _, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: "Work", Head: "work"}); err != nil {
		t.Fatal(err)
	}
	pullRun := func(head string) *FakeGitCiRun {
		runs, err := host.AwaitCi(t.Context(), testGitApp, head)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(runs, func(run *FakeGitCiRun) bool { return run.Event == FakeGitCiPullRequest })
		if i < 0 {
			t.Fatal("no run on the pull request")
		}
		return runs[i]
	}
	run := pullRun("work")
	if got := testGitConclusions(run); got["checks"] != FakeGitCiFailure || got["ur-gate"] != FakeGitCiFailure {
		t.Fatal(got)
	}
	checks := run.Jobs[0]
	if !strings.Contains(checks.Log, "1:// TODO\n::error file=later.go,line=1,title=todo::left to do\nError: Process completed with exit code 3.\nafter\n") ||
		len(checks.Annotations) != 1 || *checks.Annotations[0] != (FakeGitAnnotation{Path: "later.go", StartLine: 1, EndLine: 1, Level: "failure", Title: "todo", Message: "left to do"}) {
		t.Fatalf("%q %+v", checks.Log, checks.Annotations)
	}
	addTestGitBranch(t, host, testGitDana, "work", map[string]string{"later.go": "package main\n"})
	if got := testGitConclusions(pullRun("work")); got["checks"] != FakeGitCiSuccess || got["ur-gate"] != FakeGitCiSuccess {
		t.Fatal(got)
	}
	// main's own push has no base to compare with, which set -u makes a failure of the job
	addTestGitBranch(t, host, testGitDana, "main", map[string]string{"x.go": "package main\n"})
	runs, err := host.AwaitCi(t.Context(), testGitApp, "main")
	if err != nil || len(runs) != 1 || runs[0].Conclusion != FakeGitCiFailure || !strings.Contains(runs[0].Jobs[0].Log, "GITHUB_BASE_REF: unbound variable") {
		t.Fatalf("%+v %v", runs, err)
	}
	checkTestGitHost(t, host)
	// an action the fake has no form of is named
	unscripted, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Branch: "actions", Message: "Add an action", Removes: []string{".github/workflows/ur-ci-gate.yml"}, Files: map[string]string{".github/workflows/a.yml": "on: push\njobs:\n  a:\n    steps:\n      - uses: acme/action@v1\n"}})
	if err != nil {
		t.Fatal(err)
	}
	if runs, err := host.AwaitCi(t.Context(), testGitApp, unscripted); err != nil || runs[0].Conclusion != FakeGitCiFailure || !errors.Is(host.Err(), ErrFakeGitUnscripted) || !strings.Contains(host.Err().Error(), "acme/action@v1") {
		t.Fatal(runs, err, host.Err())
	}
}

// A matrix and a reusable workflow are more than one job, which the fake doesn't read: a script for the job is never
// asked, and the test's end names it, rather than one job's outcome standing for several.
func TestFakeGitHostCiUnreadJobs(t *testing.T) {
	for _, body := range []string{
		"    strategy:\n      matrix:\n        go: [a, b]\n    steps:\n      - run: \"true\"\n",
		"    uses: acme/app/.github/workflows/shared.yml@main\n",
	} {
		host := newTestGitHost(t, nil)
		addTestGitApp(t, host, &FakeGitRepositoryArgs{})
		asked := atomic.Int64{}
		host.ScriptCi("", "", func(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error) {
			asked.Add(1)
			return &FakeGitCiResult{Conclusion: FakeGitCiSuccess}, nil
		})
		addTestGitBranch(t, host, testGitDana, "work", map[string]string{".github/workflows/many.yml": "on: push\njobs:\n  many:\n" + body})
		runs, err := host.AwaitCi(t.Context(), testGitApp, "work")
		if err != nil || len(runs) != 1 || runs[0].Conclusion != FakeGitCiFailure {
			t.Fatalf("%q %+v %v", body, runs, err)
		}
		if asked.Load() != 0 || !errors.Is(host.Err(), ErrFakeGitUnscripted) || !strings.Contains(host.Err().Error(), "many") {
			t.Fatal(body, asked.Load(), host.Err())
		}
	}
}

// What a trigger's own words keep out: tags where a branch is pushed, a pattern taken back, and actions of a pull request
// it doesn't name.
func TestFakeGitHostCiFilters(t *testing.T) {
	workflows := map[string]string{}
	for name, on := range map[string]string{
		"tags":     "{push: {tags: ['v*']}}",
		"both":     "{push: {tags: ['v*'], branches: [work]}}",
		"except":   "{push: {branches: ['**', '!skip/**']}}",
		"opened":   "{pull_request: {types: [opened]}}",
		"moved":    "{pull_request: {types: [synchronize]}}",
		"any-pull": "pull_request",
	} {
		workflows[".github/workflows/"+name+".yml"] = "name: " + name + "\non: " + on + "\njobs:\n  one:\n    steps: []\n"
	}
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: workflows})
	host.ScriptCi("", "", FakeGitCiAnswer(&FakeGitCiResult{}))
	started := func(commit string) []string {
		runs, err := host.AwaitCi(t.Context(), testGitApp, commit)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, run := range runs {
			names = append(names, run.Name)
		}
		slices.Sort(names)
		return names
	}
	if names := started(addTestGitBranch(t, host, testGitDana, "skip/this", map[string]string{"a": "a\n"})); len(names) != 0 {
		t.Fatal(names)
	}
	work := addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "a\n"})
	if names := started(work); !slices.Equal(names, []string{"both", "except"}) {
		t.Fatal(names)
	}
	if _, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: "Work", Head: "work"}); err != nil {
		t.Fatal(err)
	}
	if names := started(work); !slices.Equal(names, []string{"any-pull", "both", "except", "opened"}) {
		t.Fatal(names)
	}
	if names := started(addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "b\n"})); !slices.Equal(names, []string{"any-pull", "both", "except", "moved"}) {
		t.Fatal(names)
	}
	checkTestGitHost(t, host)
}

// Which jobs run for how those they need went: a cleanup after a failure however far back, one that never waits, and one
// for another event. A condition the fake doesn't read fails its job and is named, whatever the script says.
func TestFakeGitHostCiConditions(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	host.ScriptCi("", "", FakeGitCiAnswer(&FakeGitCiResult{}))
	host.ScriptCi("", "breaks", FakeGitCiAnswer(&FakeGitCiResult{Conclusion: FakeGitCiFailure}))
	host.ScriptCi("", "works", FakeGitCiAnswer(&FakeGitCiResult{Outputs: map[string]string{"code": "true"}}))
	host.ScriptCi("", "reads-output", FakeGitCiShell(nil))
	addTestGitBranch(t, host, testGitDana, "work", map[string]string{".github/workflows/jobs.yml": `on: push
jobs:
  breaks: {steps: []}
  works: {steps: []}
  after: {needs: breaks, steps: []}
  far-cleanup: {needs: after, if: failure(), steps: []}
  no-cleanup: {needs: works, if: failure(), steps: []}
  whatever: {needs: [breaks, works], if: "${{ !cancelled() }}", steps: []}
  on-pull: {if: "github.event_name == 'pull_request'", steps: []}
  on-push: {needs: works, if: "github.event_name != 'pull_request' && needs.works.result == 'success'", steps: []}
  read-result: {needs: breaks, if: "always() && needs.breaks.result == 'failure'", steps: []}
  waits: {needs: breaks, if: "needs.breaks.result == 'failure'", steps: []}
  never: {if: false, steps: []}
  code-changed: {needs: works, if: "needs.works.outputs.code == 'true'", steps: []}
  code-same: {needs: works, if: "needs.works.outputs.code != 'true'", steps: []}
  no-output: {needs: breaks, if: "always() && needs.breaks.outputs.code == 'true'", steps: []}
  reads-output: {needs: works, steps: [{run: "test '${{ needs.works.outputs.code }}' = true && test -z '${{ github.event.pull_request.title }}'"}]}
`})
	runs, err := host.AwaitCi(t.Context(), testGitApp, "work")
	if err != nil || len(runs) != 1 {
		t.Fatal(runs, err)
	}
	for job, conclusion := range testGitConclusions(runs[0]) {
		expected := map[string]string{
			"breaks": FakeGitCiFailure, "works": FakeGitCiSuccess, "far-cleanup": FakeGitCiSuccess, "whatever": FakeGitCiSuccess,
			"on-push": FakeGitCiSuccess, "read-result": FakeGitCiSuccess, "code-changed": FakeGitCiSuccess, "reads-output": FakeGitCiSuccess,
		}[job]
		if expected == "" {
			expected = FakeGitCiSkipped
		}
		if conclusion != expected {
			t.Error(job, conclusion)
		}
	}
	checkTestGitHost(t, host)
	// an output its job's script never gave is unread too, as is a job this one doesn't need
	for _, condition := range []string{"github.actor == 'dana'", "success() || failure()", "contains(github.ref, 'x')",
		"needs.zero.outputs.code == 'true'", "needs.two.result == 'success'"} {
		unread := newTestGitHost(t, nil)
		addTestGitApp(t, unread, &FakeGitRepositoryArgs{})
		unread.ScriptCi("", "", FakeGitCiAnswer(&FakeGitCiResult{}))
		addTestGitBranch(t, unread, testGitDana, "work", map[string]string{".github/workflows/a.yml": "on: push\njobs:\n  zero:\n    steps: []\n  two:\n    steps: []\n  one:\n    needs: zero\n    if: " + condition + "\n    steps: []\n"})
		runs, err := unread.AwaitCi(t.Context(), testGitApp, "work")
		if err != nil || len(runs) != 1 || runs[0].Conclusion != FakeGitCiFailure || !errors.Is(unread.Err(), ErrFakeGitUnscripted) || !strings.Contains(unread.Err().Error(), fmt.Sprintf("%q", condition)) {
			t.Fatal(condition, runs, err, unread.Err())
		}
	}
}

// A job reads its pull request's title as a value and never as a part of its script, and a push's job reads it empty.
func TestFakeGitHostCiPullTitle(t *testing.T) {
	const title = `Mend "$HOME" and $(false)`
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	host.ScriptCi("", "", FakeGitCiShell(nil))
	head := addTestGitBranch(t, host, testGitDana, "work", map[string]string{".github/workflows/a.yml": `on: [push, pull_request]
jobs:
  one:
    env:
      TITLE: ${{ github.event.pull_request.title }}
    steps:
      - run: printf '%s has [%s]\n' "$GITHUB_EVENT_NAME" "$TITLE"
`})
	if _, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: title, Head: "work"}); err != nil {
		t.Fatal(err)
	}
	runs, err := host.AwaitCi(t.Context(), testGitApp, head)
	if err != nil || len(runs) != 2 {
		t.Fatalf("%+v %v", runs, err)
	}
	for _, run := range runs {
		expected := map[string]string{FakeGitCiPush: "push has []\n", FakeGitCiPullRequest: "pull_request has [" + title + "]\n"}[run.Event]
		if run.Conclusion != FakeGitCiSuccess || run.Jobs[0].Log != expected {
			t.Errorf("%s: %s %q", run.Event, run.Conclusion, run.Jobs[0].Log)
		}
	}
	checkTestGitHost(t, host)
}

// A checkout leaves what the forge's does: one commit and no other branch, or with fetch-depth: 0 the whole history, on
// a pull request at its head. What would change how a step runs and the shell doesn't read is named, never passed over.
func TestFakeGitHostCiShellReads(t *testing.T) {
	for _, workflow := range []struct {
		body string
		// what Err names; empty for one that runs and passes
		unread string
	}{
		{body: `on: pull_request
jobs:
  shallow:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    env:
      UR_TITLE: ${{ github.event.pull_request.title }}
    steps:
      - id: get
        uses: actions/checkout@v4
      - run: |
          test "$UR_TITLE" = Work
          test "$(git rev-list --count HEAD)" = 1
          if git rev-parse --verify --quiet origin/main; then exit 1; fi
          test "$GITHUB_REF $GITHUB_REF_NAME" = "refs/pull/1/head 1/head"
          test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
  whole:
    steps:
      - uses: actions/checkout@v4
        with: {fetch-depth: 0}
      - run: |
          test "$(git rev-list --count HEAD)" = 2
          test "$(git merge-base HEAD "origin/$GITHUB_BASE_REF")" = "$(git rev-parse HEAD~1)"
`},
		{body: "on: pull_request\njobs:\n  one:\n    steps:\n      - run: \"true\"\n        working-directory: web\n", unread: `a step's "working-directory"`},
		{body: "on: pull_request\njobs:\n  one:\n    steps:\n      - run: \"false\"\n        continue-on-error: true\n", unread: `a step's "continue-on-error"`},
		{body: "on: pull_request\njobs:\n  one:\n    container: node\n    steps: []\n", unread: `a job's "container"`},
		{body: "on: pull_request\ndefaults: {run: {shell: sh}}\njobs:\n  one:\n    steps: []\n", unread: `a job's "defaults"`},
		{body: "on: pull_request\njobs:\n  one:\n    steps:\n      - uses: actions/checkout@v4\n        with: {ref: main}\n", unread: `a checkout's "ref"`},
	} {
		host := newTestGitHost(t, nil)
		addTestGitApp(t, host, &FakeGitRepositoryArgs{})
		host.ScriptCi("", "", FakeGitCiShell(nil))
		head := addTestGitBranch(t, host, testGitDana, "work", map[string]string{".github/workflows/a.yml": workflow.body})
		if _, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: "Work", Head: "work"}); err != nil {
			t.Fatal(err)
		}
		runs, err := host.AwaitCi(t.Context(), testGitApp, head)
		if err != nil || len(runs) != 1 || (runs[0].Conclusion == FakeGitCiSuccess) != (workflow.unread == "") {
			t.Fatalf("%s %+v %v %v", workflow.body, runs, err, host.Err())
		}
		if workflow.unread == "" {
			checkTestGitHost(t, host)
		} else if !errors.Is(host.Err(), ErrFakeGitUnscripted) || !strings.Contains(host.Err().Error(), workflow.unread) {
			t.Fatal(workflow.unread, host.Err())
		}
	}
}
