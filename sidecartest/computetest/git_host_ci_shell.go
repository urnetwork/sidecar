//go:build !js

// A CI job run for real (FakeGitCiShell): its workflow's own steps in a shell, in a clone of the commit, with the
// variables a runner sets, so a workflow a product wrote is held by what it does rather than by a script's word. The
// tools its steps call are the test's, on the PATH it gives.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What FakeGitCiShell runs steps with.
type FakeGitCiShellArgs struct {
	// The environment of every step, "PATH=..." among it. A runner's own variables, the workflow's env and the job's
	// come after it.
	Env []string
	// The shell each run step's text is given to, as a file; nil takes bash as the forge's runner has it.
	Shell []string
}

// An expression in a workflow's text, and those a step may use here.
var fakeGitCiExpression = regexp.MustCompile(`\$\{\{\s*([^}]*?)\s*\}\}`)
var fakeGitCiNeedResult = regexp.MustCompile(`^needs\.([A-Za-z0-9_-]+)\.result$`)

// A runner's command that notes a line: "::error file=a.go,line=3,title=Lint::undefined: x".
var fakeGitCiNote = regexp.MustCompile(`(?m)^::(notice|warning|error)(?: ([^:\n]*))?::(.*)$`)

// What a workflow says of a job, a step or a checkout that changes nothing of how its steps run here (identifiers).
var (
	fakeGitCiQuietJobKeys      = []string{"runs-on", "permissions", "timeout-minutes", "concurrency", "outputs"}
	fakeGitCiQuietStepKeys     = []string{"id", "timeout-minutes"}
	fakeGitCiCheckoutInputKeys = []string{"fetch-depth", "fetch-tags", "persist-credentials"}
)

// Runs a job's steps in order until one fails, each run step in the shell and actions/checkout as the clone itself. The
// log is what they printed, and ::error, ::warning and ::notice lines become the job's notes. An action, an expression
// past needs.<job>.result, a condition fakeGitCiCondition doesn't read, and a key that would change how a step runs is
// one the fake was not scripted for, and fails the job naming it.
func FakeGitCiShell(args *FakeGitCiShellArgs) FakeGitCiScript {
	if args == nil {
		args = &FakeGitCiShellArgs{Env: []string{"PATH=" + os.Getenv("PATH")}}
	}
	return func(ctx context.Context, job *FakeGitCiJob) (*FakeGitCiResult, error) {
		if err := fakeGitCiUnread("a job", job.Other, fakeGitCiQuietJobKeys); err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp(job.host.dir, "job-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		log := &strings.Builder{}
		run := &fakeGitCiShellRun{args: args, job: job, dir: dir, log: log}
		result := &FakeGitCiResult{Conclusion: FakeGitCiSuccess}
		for i, step := range job.Steps {
			failed := result.Conclusion == FakeGitCiFailure
			goes, err := fakeGitCiCondition(step.If, &fakeGitCiStanding{event: job.Event, needs: job.Needs, passed: !failed, failed: failed})
			if err != nil {
				return nil, err
			}
			if !goes {
				continue
			}
			broke, err := run.step(ctx, i, &step)
			if err != nil {
				return nil, err
			}
			if broke && !failed {
				result.Conclusion = FakeGitCiFailure
				result.Title = fmt.Sprintf("step %d failed", i+1)
			}
		}
		result.Log = log.String()
		for _, note := range fakeGitCiNote.FindAllStringSubmatch(result.Log, -1) {
			annotation := &FakeGitAnnotation{Level: map[string]string{"error": "failure", "warning": "warning", "notice": "notice"}[note[1]], Message: note[3]}
			for _, field := range strings.Split(note[2], ",") {
				name, value, _ := strings.Cut(field, "=")
				switch name {
				case "file":
					annotation.Path = value
				case "line":
					annotation.StartLine, _ = strconv.Atoi(value)
				case "endLine":
					annotation.EndLine, _ = strconv.Atoi(value)
				case "title":
					annotation.Title = value
				}
			}
			result.Annotations = append(result.Annotations, annotation)
		}
		return result, nil
	}
}

type fakeGitCiShellRun struct {
	args *FakeGitCiShellArgs
	job  *FakeGitCiJob
	dir  string
	log  *strings.Builder
}

// An error naming the first key the file gives that the shell neither reads nor may pass over.
func fakeGitCiUnread(what string, given map[string]any, known []string) error {
	for _, key := range slices.Sorted(maps.Keys(given)) {
		if !slices.Contains(known, key) {
			return fmt.Errorf("%w: %s's %q", ErrFakeGitUnscripted, what, key)
		}
	}
	return nil
}

// The text with its expressions filled in.
func (self *fakeGitCiShellRun) fill(text string) (string, error) {
	var unknown error
	filled := fakeGitCiExpression.ReplaceAllStringFunc(text, func(expression string) string {
		inner := fakeGitCiExpression.FindStringSubmatch(expression)[1]
		if need := fakeGitCiNeedResult.FindStringSubmatch(inner); need != nil {
			if conclusion, ok := self.job.Needs[need[1]]; ok {
				return conclusion
			}
		}
		unknown = errors.Join(unknown, fmt.Errorf("%w: an expression %q", ErrFakeGitUnscripted, inner))
		return ""
	})
	return filled, unknown
}

// Runs one step and answers whether it failed; an error is the fake's own.
func (self *fakeGitCiShellRun) step(ctx context.Context, index int, step *FakeGitCiStep) (bool, error) {
	tree := filepath.Join(self.dir, "work")
	if err := fakeGitCiUnread("a step", step.Other, fakeGitCiQuietStepKeys); err != nil {
		return false, err
	}
	if step.Uses != "" {
		if action, _, _ := strings.Cut(step.Uses, "@"); action != "actions/checkout" {
			return false, fmt.Errorf("%w: a step's action %q", ErrFakeGitUnscripted, step.Uses)
		}
		if err := fakeGitCiUnread("a checkout", step.With, fakeGitCiCheckoutInputKeys); err != nil {
			return false, err
		}
		return false, self.checkout(ctx, tree, step.With["fetch-depth"])
	}
	if err := os.MkdirAll(tree, 0o755); err != nil {
		return false, err
	}
	text, err := self.fill(step.Run)
	if err != nil {
		return false, err
	}
	file := filepath.Join(self.dir, fmt.Sprintf("step-%d.sh", index+1))
	if err := os.WriteFile(file, []byte(text), 0o700); err != nil {
		return false, err
	}
	ref := "refs/heads/" + self.job.Branch
	if self.job.Event == FakeGitCiPullRequest {
		ref = fmt.Sprintf("refs/pull/%d/head", self.job.Pull)
	}
	env := append(slices.Clone(self.args.Env), "HOME="+self.dir, "CI=true", "GITHUB_ACTIONS=true",
		"GITHUB_REPOSITORY="+self.job.Repository, "GITHUB_SHA="+self.job.Commit, "GITHUB_EVENT_NAME="+self.job.Event,
		"GITHUB_WORKFLOW="+self.job.WorkflowName, "GITHUB_JOB="+self.job.Job, "GITHUB_WORKSPACE="+tree,
		"GITHUB_RUN_ATTEMPT="+strconv.Itoa(self.job.Attempt), "GITHUB_REF="+ref,
		"GITHUB_REF_NAME="+strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/pull/"))
	if self.job.Event == FakeGitCiPullRequest {
		env = append(env, "GITHUB_BASE_REF="+self.job.Base, "GITHUB_HEAD_REF="+self.job.Branch)
	}
	for _, values := range []map[string]string{self.job.Env, step.Env} {
		for _, name := range slices.Sorted(maps.Keys(values)) {
			value, err := self.fill(values[name])
			if err != nil {
				return false, err
			}
			env = append(env, name+"="+value)
		}
	}
	shell := self.args.Shell
	if shell == nil {
		shell = []string{"bash", "--noprofile", "--norc", "-eo", "pipefail"}
	}
	command := exec.CommandContext(ctx, shell[0], append(slices.Clone(shell[1:]), file)...)
	command.Dir, command.Env = tree, env
	command.Stdout, command.Stderr = self.log, self.log
	err = command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil {
		fmt.Fprintf(self.log, "Error: Process completed with exit code %d.\n", exit.ExitCode())
		return true, nil
	}
	return false, err
}

// Leaves the job's commit in tree as the forge's checkout does: depth commits of it alone, one where the step names no
// fetch-depth, or for 0 all of its history with every branch under origin.
func (self *fakeGitCiShellRun) checkout(ctx context.Context, tree string, depth any) error {
	if depth == nil {
		depth = 1
	}
	count, err := strconv.Atoi(fmt.Sprint(depth))
	if err != nil || count < 0 {
		return fmt.Errorf("%w: a checkout's fetch-depth %q", ErrFakeGitUnscripted, fmt.Sprint(depth))
	}
	// a pull request's head outlives its branch, so the commit is asked for by its name
	fetch := []string{"-C", tree, "fetch", "--quiet", "origin", self.job.Commit}
	if count == 0 {
		fetch = append(fetch, "+refs/heads/*:refs/remotes/origin/*")
	} else {
		fetch = slices.Insert(fetch, 4, "--no-tags", "--depth="+strconv.Itoa(count))
	}
	format := "sha1"
	if len(self.job.Commit) == 64 {
		format = "sha256"
	}
	for _, args := range [][]string{
		{"init", "--quiet", "--object-format=" + format, tree},
		{"-C", tree, "remote", "add", "origin", "file://" + self.job.repository.dir},
		fetch,
		{"-C", tree, "checkout", "--quiet", "--detach", self.job.Commit},
	} {
		if out, err := self.job.host.command(ctx, self.dir, nil, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("%w %s: %w: %s", ErrFakeGitProgram, strings.Join(args, " "), err, out)
		}
	}
	return nil
}
