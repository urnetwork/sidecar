//go:build !ios_extension && !sidecar_http && !js

// The outside git repositories a person chooses for a session or a schedule (DESIGN-THIRD-PASS.md entry 6, §57;
// CO-191): what the approval holds, and what a run starts with.
package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The choice is a line of the schedule's card and of what widens it, and an approval without one reads as before. A
// name in any other form than the list's own is refused.
func TestProgramStandingGitRepositories(t *testing.T) {
	settings := DefaultProgramActionSettings()
	approval := testStandingApproval()
	before, err := NewProgramScheduleAction(approval, settings)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before.Bytes, []byte("git_repositories")) {
		t.Error("an approval without repositories names them")
	}
	chosen := testStandingApproval()
	chosen.Scope, err = programStandingScopeOf(&ProgramStandingScope{GitRepositories: []string{"git.own.example:2222/srv/app", "code.example/acme/app", "code.example/acme/app"}}, settings)
	if err != nil || !slices.Equal(chosen.Scope.GitRepositories, []string{"code.example/acme/app", "git.own.example:2222/srv/app"}) {
		t.Fatalf("%q, %v", chosen.Scope.GitRepositories, err)
	}
	action, err := NewProgramScheduleAction(chosen, settings)
	if err != nil {
		t.Fatal(err)
	}
	if lines := action.Action.GetDeviceAction().GetLines(); !slices.Contains(lines, "Git repositories: code.example/acme/app, git.own.example:2222/srv/app. Each push still asks you") {
		t.Errorf("%q", lines)
	}
	read, err := ParseProgramStandingBody(action.Action.GetDeviceAction().GetBody(), settings)
	if err != nil || !read.CoversGitRepository("code.example/acme/app") || read.CoversGitRepository("code.example/acme/other") {
		t.Errorf("%+v, %v", read, err)
	}
	if domains := read.domains(); domains["code.example"] != "a git host" || domains["git.own.example"] != "a git host" {
		t.Errorf("%q", domains)
	}
	for _, name := range []string{"", "code.example", "git@code.example:acme/app.git", "https://code.example/acme/app", "code.example/acme/app.git", "CODE.example/acme/app", "code.example/acme/../app"} {
		if _, err := programStandingScopeOf(&ProgramStandingScope{GitRepositories: []string{name}}, settings); !errors.Is(err, ErrProgramActionInvalid) {
			t.Errorf("%q: %v", name, err)
		}
		if _, err := NewProgramScheduleAction(testProgramStandingWith(name), settings); !errors.Is(err, ErrProgramActionInvalid) {
			t.Errorf("an approval of %q: %v", name, err)
		}
	}
}

// A schedule's approval over the one repository name.
func testProgramStandingWith(name string) *ProgramStandingApproval {
	approval := testStandingApproval()
	approval.Scope.GitRepositories = []string{name}
	return approval
}

// A scheduled run starts with the repositories of its approval, whatever its program's spec names, and keeps them when
// the approval's own copy changes. A session starts with those of its spec.
func TestHarnessGitHostStart(t *testing.T) {
	start := testScheduledOrigin()
	start.Approval.Scope.GitRepositories = []string{"code.example/acme/app"}
	origin := start.origin()
	start.Approval.Scope.GitRepositories[0] = "code.example/acme/other"
	spec := &HarnessAgentSpec{GitHostRepositories: []string{"code.example/acme/spec"}}
	if got := (&harnessAgentStart{}).gitHosts(spec, origin); got == nil || !slices.Equal(got.Chosen, []string{"code.example/acme/app"}) {
		t.Errorf("a scheduled run: %+v", got)
	}
	if got := (&harnessAgentStart{}).gitHosts(spec, nil); got == nil || !slices.Equal(got.Chosen, spec.GitHostRepositories) {
		t.Errorf("a session: %+v", got)
	}
	if got := (&harnessAgentStart{}).gitHosts(&HarnessAgentSpec{}, testScheduledOrigin().origin()); got != nil {
		t.Errorf("a scheduled run with none: %+v", got)
	}
}

// A session starts with the person's choice in its run's file, chosen and not opened, and a name in another form starts
// none.
func TestHarnessAgentGitRepositories(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel, GitHostRepositories: []string{"code.example/acme/app"}})
	if err != nil {
		t.Fatal(err)
	}
	run, err := world.runs.Get(agent.Run().Id())
	if err != nil || !slices.Equal(run.GitHostRepositories, []RunGitHostRepository{{Name: "code.example/acme/app"}}) {
		t.Errorf("%+v, %v", run, err)
	}
	if opened, err := agent.Run().GitHostOpened("code.example/acme/app"); !opened || err != nil || agent.Run().Tainted() || agent.Run().Scheduled() {
		t.Errorf("the chosen repository: %t, %v", opened, err)
	}
	for _, name := range []string{"git@code.example:acme/app.git", "code.example", strings.Repeat("a", 2000) + "/app"} {
		if _, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel, GitHostRepositories: []string{name}}); !errors.Is(err, ErrHarnessSpecInvalid) {
			t.Errorf("%.40q: %v", name, err)
		}
	}
}
