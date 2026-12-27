//go:build !ios_extension && !sidecar_http

package sidecar

// The tests a mutation run may keep (program_template_mutation.go).

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"
)

// A repair whose fix also adds tests, which pass on the base, and what the
// checker measured of each.
type templateTestMutantWork struct {
	*templateTestRunWork
	tests   []string
	mutants []ProgramTemplateMutantTest
}

// The fix, with the tests it adds.
func (self *templateTestMutantWork) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	tree, err := self.templateTestRunWork.Fix(ctx, request)
	tree["api/user_test.go"] = strings.Join(self.tests, "\n")
	return tree, err
}

// The base's report, with a result for each added test.
func (self *templateTestMutantWork) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	data, exit, err := self.templateTestRunWork.CheckTree(ctx, tree, check, pin, env)
	if check.Whole {
		for _, name := range strings.Fields(tree["api/user_test.go"]) {
			data = []byte(strings.Replace(string(data), "</testsuite>", `<testcase name="`+name+`"/></testsuite>`, 1))
		}
	}
	return data, exit, err
}

// The mutants the test measured.
func (self *templateTestMutantWork) FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	return ProgramTemplateFinishEvidence{Mutants: self.mutants}, ctx.Err()
}

// A mutation run keeps a test that passes on unchanged code when its mutant's
// evidence names it (§41.16), and refuses one no mutant answers for. Any other
// template's new test must have failed on the base (§41.8).
func TestProgramTemplateMutantTests(t *testing.T) {
	proof := ProgramTemplateMutantTest{Test: "/limit", Built: true, Passes: [5]bool{true, true, true, true, true}, FailedOnMutant: true, Asserts: true}
	flaky := proof
	flaky.Passes[4] = false
	equivalent := proof
	equivalent.Equivalent = true
	for _, row := range []struct {
		name, template string
		tests          []string
		mutant         ProgramTemplateMutantTest
		want           string
	}{
		{name: "proved", template: "mutation", tests: []string{"limit"}, mutant: proof, want: ""},
		{name: "one too many", template: "mutation", tests: []string{"limit", "other"}, mutant: proof, want: "new test /other has no mutant it fails on"},
		{name: "flaky", template: "mutation", tests: []string{"limit"}, mutant: flaky, want: "mutant test failed its filters"},
		{name: "equivalent", template: "mutation", tests: []string{"limit"}, mutant: equivalent, want: "mutant test failed its filters"},
		{name: "another template", template: "guardrails", tests: []string{"limit"}, mutant: proof, want: "new test /limit did not fail on the base"},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			run, work := testTemplateRepair("clean")
			run.template.Id, run.approval.Template.Id, run.approval.Template.Prefix = row.template, row.template, "ur/"+row.template+"/"
			run.work = &templateTestMutantWork{templateTestRunWork: work, tests: row.tests, mutants: []ProgramTemplateMutantTest{row.mutant}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			result, err := run.run(ctx)
			if row.want != "" {
				if err == nil || !strings.Contains(err.Error(), row.want) || result.tree != nil || len(work.requests) != 3 {
					t.Fatalf("ended with %v after %d attempts", err, len(work.requests))
				}
				return
			}
			if err != nil || result.fixed != 1 || !maps.Equal(result.tree, map[string]string{"api/user.go": "fixed", ".golangci.yml": "errcheck: on", "api/user_test.go": "limit"}) {
				t.Fatalf("%+v: %v", result, err)
			}
		}()
	}
}
