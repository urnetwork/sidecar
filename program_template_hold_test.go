//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The settings line that lets mutation findings hold a pull request, read by the installed job's own shell. Not in a
// browser's build, which starts no program.

import (
	"strings"
	"testing"
)

// §41.13: mutation findings are notes until the person writes the line that makes them hold in the template's own
// settings. It holds a pull request alone, never PIT's findings, and no line makes a missing tool a note.
func TestProgramTemplateHoldLine(t *testing.T) {
	const settings = ".ur/mutation/env"
	gremlins := ProgramTemplateCheck{Tool: "Gremlins", Command: []string{"gremlins", "unleash"}}
	pit := ProgramTemplateCheck{Tool: "PIT", Command: []string{"gradle", "pitest"}}
	pull := []string{"GITHUB_BASE_REF=main"}
	for _, row := range []struct {
		name   string
		check  ProgramTemplateCheck
		lines  string
		env    []string
		exit   string
		passed bool
	}{
		{name: "no line", check: gremlins, lines: "CI=true", env: pull, exit: "10", passed: true},
		{name: "the line", check: gremlins, lines: "CI=true\nUR_HOLD=1", env: pull, exit: "10"},
		{name: "the line and no finding", check: gremlins, lines: "UR_HOLD=1", env: pull, exit: "0", passed: true},
		{name: "a line turned off", check: gremlins, lines: "UR_HOLD=0", env: pull, exit: "10", passed: true},
		{name: "a line in a comment", check: gremlins, lines: "# UR_HOLD=1", env: pull, exit: "10", passed: true},
		{name: "a push", check: gremlins, lines: "UR_HOLD=1", exit: "10", passed: true},
		{name: "a missing tool", check: gremlins, lines: "CI=true", env: pull, exit: "127"},
		{name: "PIT", check: pit, lines: "UR_HOLD=1", env: pull, exit: "1", passed: true},
	} {
		preview := &ProgramTemplatePreview{Template: "mutation", Checks: []ProgramTemplateCheck{row.check}}
		job := testTemplateWorkflowJobs(t, templateWorkflow(preview))["checks"]
		output, passed := testTemplateStep(t, job, row.env, map[string]string{row.check.Command[0]: "exit " + row.exit, settings: row.lines})
		if noted := strings.Contains(output, "It holds nothing until you set it to."); passed != row.passed || noted != (passed && row.exit != "0") {
			t.Errorf("%s: passed %v, noted %v:\n%s", row.name, passed, noted, output)
		}
	}
	// a repository that dropped the settings has set nothing
	job := testTemplateWorkflowJobs(t, templateWorkflow(&ProgramTemplatePreview{Template: "mutation", Checks: []ProgramTemplateCheck{gremlins}}))["checks"]
	if output, passed := testTemplateStep(t, job, pull, map[string]string{"gremlins": "exit 10"}); !passed || strings.Contains(output, "grep") {
		t.Errorf("without the settings: passed %v:\n%s", passed, output)
	}

	// the install's pull request says where the line goes, only where it would do something
	for _, row := range []struct {
		checks  []ProgramTemplateCheck
		actions bool
		says    bool
	}{
		{checks: []ProgramTemplateCheck{gremlins, pit}, actions: true, says: true},
		{checks: []ProgramTemplateCheck{pit}, actions: true},
		{checks: []ProgramTemplateCheck{{Tool: "Go", Holds: true}}, actions: true},
		{checks: []ProgramTemplateCheck{gremlins}},
	} {
		body := (&ProgramTemplatePreview{Template: "mutation", Checks: row.checks, Actions: row.actions}).body(&templateBaseline{})
		if says := strings.Contains(body, "until you add the line `UR_HOLD=1` to `"+settings+"`"); says != row.says {
			t.Errorf("a pull request with %d checks and CI %v says:\n%s", len(row.checks), row.actions, body)
		}
	}
	for _, name := range []string{"mutation", "dead-code", "evals"} {
		preview := &ProgramTemplatePreview{Template: name}
		found := false
		for _, file := range releaseTemplate(name).Template.Install {
			found = found || file.Path == preview.settingsPath() && file.Strategy == "adopt"
		}
		if !found {
			t.Errorf("%s installs no settings at %s that an update keeps", name, preview.settingsPath())
		}
	}
}
