//go:build !ios_extension && !sidecar_http

// golangci-lint runs many linters in one command. A person's marks on one of
// them never pause the others.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// The findings of two linters under one command, with gocritic marked by the
// person until it pauses.
func testTemplateLinterHealth(t *testing.T) (*ProgramVersion, *templateHealthRecord, string, string) {
	t.Helper()
	check := ProgramTemplateCheck{Language: "Go", Tool: "golangci-lint", Version: "1", Reader: "golangci", Command: []string{"golangci-lint", "run"}, Config: []string{".golangci.yml"}}
	template := &ProgramTemplate{Id: "guardrails", Version: "1.0", Checks: []ProgramTemplateCheck{check},
		Install: []ProgramTemplateFile{{Path: ".golangci.yml", Content: "version: \"2\"\n"}}, Selection: &ProgramTemplateSelection{Repository: "acme/api"}}
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Kind: ProgramKindTemplate, Id: NewId(), Template: template}}
	limit := DefaultProgramSettings().TemplateMaxByteCount
	critic := templateFindingCheck(check, `{"FromLinter":"gocritic","Text":"elseif: can replace"}`)
	errs := templateFindingCheck(check, `{"FromLinter":"errcheck","Text":"unchecked"}`)
	var changes []templateObservation
	for range 21 {
		changes = append(changes, templateObservation{Rule: critic, FindingId: NewId()})
	}
	changes = append(changes, templateObservation{Rule: errs, FindingId: NewId()})
	var health *templateHealthRecord
	health, err := health.observed(template, changes, limit)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range changes[:3] {
		request := &ProgramTemplateCheckRequest{ProgramId: version.Program.Id, EntryId: version.EntryId, Rule: critic, FindingId: &change.FindingId}
		if health, err = request.change(version, health, false, true, limit); err != nil {
			t.Fatal(err)
		}
	}
	return version, health, critic, errs
}

// Three marks of 21 pause gocritic alone, on a row of its own.
func TestProgramTemplateLinterPausesAlone(t *testing.T) {
	version, health, critic, errs := testTemplateLinterHealth(t)
	limit := DefaultProgramSettings().TemplateMaxByteCount
	if critic != "Go/golangci-lint/gocritic" || errs != "Go/golangci-lint/errcheck" {
		t.Fatalf("linters named %q and %q", critic, errs)
	}
	paused, err := health.paused(version.Program.Template, limit)
	if err != nil || len(paused) != 1 || !paused[critic] {
		t.Fatalf("paused %v, %v", paused, err)
	}
	view, err := (&templateCheckSnapshot{program: version.Program.Id, entry: version.EntryId, health: health, canEdit: true}).view(version, limit)
	if err != nil || len(view.Rows) != 3 {
		t.Fatalf("rows %+v, %v", view, err)
	}
	tools := []string{}
	for _, row := range view.Rows {
		tools = append(tools, row.Tool+" "+row.State)
	}
	if !slices.Equal(tools, []string{"golangci-lint unavailable", "errcheck unavailable", "gocritic paused"}) || !view.Rows[2].CanResume || view.Rows[2].Health.NotUseful != 3 || view.Rows[2].Health.Reported != 21 {
		t.Fatalf("rows %v %+v", tools, view.Rows[2])
	}
	raw, err := health.encode(version.Program.Template, limit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readTemplateHealth(raw, version.Program.Template, limit); err != nil {
		t.Fatal("sealed window refused", err)
	}
	for _, rule := range []string{"Go/golangci-lint/", "Go/golangci-lint/a b", "Go/other/gocritic", "Go/golangci-lint/golangci-lint"} {
		if templateRuleRevision(version.Program.Template, map[string]string{"Go/golangci-lint": "1"}, rule) != "" {
			t.Errorf("accepted rule %q", rule)
		}
	}
}

// The repair fixture with a second linter whose finding the fixer leaves.
type templateTestLinterWork struct {
	*templateTestRunWork
}

// Both linters report on the base. The fix settles errcheck's finding only.
func (self *templateTestLinterWork) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if check.Whole {
		return self.templateTestRunWork.CheckTree(ctx, tree, check, pin, env)
	}
	critic := `{"FromLinter":"gocritic","Text":"elseif"}`
	if tree["api/user.go"] == "fixed" {
		return []byte(`{"Issues":[` + critic + `]}`), 1, nil
	}
	return []byte(`{"Issues":[` + critic + `,{"FromLinter":"errcheck","Text":"missed return value"}]}`), 1, nil
}

// The fixer never hears of the paused linter, its finding enters no window,
// and the other linter's finding is still fixed.
func TestProgramTemplateLinterPausedRun(t *testing.T) {
	run, work := testTemplateRepair("clean")
	run.work = &templateTestLinterWork{templateTestRunWork: work}
	for i := range run.checks {
		run.checks[i].Language = "Go"
	}
	run.template.Checks = slices.Clone(run.checks)
	revisions, err := templateCheckRevisions(run.template)
	if err != nil {
		t.Fatal(err)
	}
	rule := templateRuleHealth{Rule: "Go/lint/gocritic", Revision: revisions["Go/lint"]}
	for range 21 {
		if err := rule.observe(templateHealthFinding{Id: NewId()}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		if err := rule.mark(rule.Findings[i].Id, true); err != nil {
			t.Fatal(err)
		}
	}
	run.health = &templateHealthRecord{Rules: []templateRuleHealth{rule}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result.fixed != 1 || result.left != 0 || len(result.observations) != 1 || result.observations[0].Rule != "Go/lint/errcheck" || !result.observations[0].Fixed ||
		!slices.Equal(result.paused, []string{"Go/lint/gocritic"}) {
		t.Fatalf("result %+v", result)
	}
	if len(work.requests) != 1 || !strings.Contains(work.requests[0].Failure, "errcheck") || strings.Contains(work.requests[0].Failure, "gocritic") {
		t.Fatalf("the fixer was sent %+v", work.requests)
	}
}
