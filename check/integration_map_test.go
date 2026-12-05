//go:build sidecar_check

// INTEGRATION.md §10.8's guard reads design case IDs and planned test definitions. The results of
// running those tests belong in DESIGN-E2E-COVERAGE.md.

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	integrationPlanPath     = "INTEGRATION.md"
	integrationDesignPath   = "DESIGN.md"
	integrationComputePath  = "DESIGN-COMPUTE.md"
	integrationUiPath       = "DESIGN-UI.md"
	integrationLedgerPath   = "DESIGN-E2E-COVERAGE.md"
	integrationMapHeading   = "### 10.5 "
	integrationTestsHeading = "### 10.10 "
)

// The source of each group of use cases and the syntax that gives them their IDs.
type integrationCaseSource struct {
	path    string
	heading string
	caseIds *regexp.Regexp
}

var integrationCaseSources = []integrationCaseSource{
	{path: integrationDesignPath, heading: "### 3.7 ", caseIds: regexp.MustCompile(`(?m)^\*\*(F[0-9]+)\.`)},
	{path: integrationDesignPath, heading: "### 22.7 ", caseIds: regexp.MustCompile(`(?m)^- \*\*(S[0-9]+[a-z]?)\*\*.*$`)},
	{path: integrationComputePath, heading: "### 3.4 ", caseIds: regexp.MustCompile(`(?m)^\|\s*(CF-[0-9]+)\s+`)},
	{path: integrationComputePath, heading: "## Owner statements", caseIds: regexp.MustCompile(`(?m)^\|\s*(CO-[0-9]+)\s*\|`)},
	{path: integrationComputePath, heading: "## Appendix F.", caseIds: regexp.MustCompile(`(?m)^\|\s*(CO-[0-9]+(?: \([^)]+\))?|\[Owner decision [0-9]+\]\([^)]*\))\s*\|`)},
	{path: integrationUiPath, heading: "## Owner statements", caseIds: regexp.MustCompile(`(?m)^>\s*(UI-[0-9]+)\b`)},
	{path: integrationLedgerPath, heading: "## Community local storage", caseIds: regexp.MustCompile(`(?m)^\|\s*(L[0-9]+)\s+`)},
	{path: integrationLedgerPath, heading: "## Cloud setup wizard", caseIds: regexp.MustCompile(`(?m)^\|\s*(CW[0-9]+)\s+`)},
	{path: integrationPlanPath, heading: "## Appendix A:", caseIds: regexp.MustCompile(`(?m)^### (CTEST-M[0-9]+-[0-9]+):`)},
}

// §10.5 selects these numbered decisions as use cases in their own right. DESIGN.md's numbered
// decision table also includes implementation details that are covered by the cases above.
var integrationStandaloneCaseIds = []string{
	"Decision 778", "Decision 811", "Decision 812", "Decision 813", "Decision 816", "Decision 817",
	"Decision 818", "Decision 819", "Decision 820", "CTEST-M12-03", "TestE2eBlogger", "TestE2eItBridge",
}

// The cases §10.1 identifies as process, umbrella, marketing or outside the designs still need rows.
var integrationNonTestCaseIds = []string{"CO-13", "CO-14", "CO-44", "UI-5", "UI-18", "UI-19", "UI-22"}

var (
	integrationScenarioPartPattern  = regexp.MustCompile(`\bS[0-9]+[a-z]\b`)
	integrationTestPattern          = regexp.MustCompile(`(?m)^<a id="([^"\n]+)"></a>[ \t\n]*^##### ([A-Z][A-Z0-9-]*-[0-9]+)\. `)
	integrationTestReferencePattern = regexp.MustCompile(`^\[([A-Z][A-Z0-9-]*-[0-9]+)\]\(#([^()]+)\)$`)
	integrationEveryTestPattern     = regexp.MustCompile(`^every test(?: \([^)]*\))?$`)
	integrationNonTestPattern       = regexp.MustCompile(`^\*not a test: .+\*$`)
	integrationTableDividerPattern  = regexp.MustCompile(`^:?-+:?$`)
)

// Finds the body under a Markdown heading up to the next heading of the same or higher level.
func integrationSection(document string, heading string) (string, bool) {
	level, _, _ := strings.Cut(heading, " ")
	var section strings.Builder
	found := false
	for line := range strings.SplitSeq(document, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if !found {
			found = strings.HasPrefix(line, heading)
			continue
		}
		marks, _, hasTitle := strings.Cut(line, " ")
		if hasTitle && strings.HasPrefix(marks, "#") && strings.Trim(marks, "#") == "" && len(marks) <= len(level) {
			break
		}
		section.WriteString(line)
		section.WriteByte('\n')
	}
	return section.String(), found
}

// The case ID and test references from the first and last cells of a §10.5 table row.
type integrationMapRow struct {
	caseId string
	tests  string
}

// Reads the two- and three-column tables in §10.5 in document order.
func integrationMapRows(section string) []integrationMapRow {
	rows := []integrationMapRow{}
	for line := range strings.SplitSeq(section, "\n") {
		line, start := strings.CutPrefix(strings.TrimSpace(line), "|")
		line, end := strings.CutSuffix(line, "|")
		if !start || !end {
			continue
		}
		caseId, rest, hasCells := strings.Cut(line, "|")
		if !hasCells {
			continue
		}
		caseId = strings.Trim(strings.TrimSpace(caseId), "`")
		tests := strings.TrimSpace(rest[strings.LastIndexByte(rest, '|')+1:])
		if tests == "Tests" || integrationTableDividerPattern.MatchString(caseId) {
			continue
		}
		if strings.HasPrefix(caseId, "CTEST-") {
			caseId, _, _ = strings.Cut(caseId, " ")
		}
		rows = append(rows, integrationMapRow{caseId: caseId, tests: tests})
	}
	return rows
}

// Checks that the coverage table's cells name planned definitions and that each design case has a row.
func integrationMapFindings(documents map[string]string) []string {
	mapSection, foundMap := integrationSection(documents[integrationPlanPath], integrationMapHeading)
	if !foundMap {
		return []string{"INTEGRATION.md lacks §10.5"}
	}
	testsSection, foundTests := integrationSection(documents[integrationPlanPath], integrationTestsHeading)
	if !foundTests {
		return []string{"INTEGRATION.md lacks §10.10"}
	}
	findings := []string{}
	testAnchors := map[string]string{}
	for _, definition := range integrationTestPattern.FindAllStringSubmatch(testsSection, -1) {
		anchor, testId := definition[1], definition[2]
		if otherTestId, repeated := testAnchors[anchor]; repeated {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.10 repeats anchor #%s for %s and %s", anchor, otherTestId, testId))
		}
		testAnchors[anchor] = testId
	}
	if len(testAnchors) == 0 {
		findings = append(findings, "INTEGRATION.md §10.10 has no planned test definitions")
	}

	mappedCaseIds := map[string]bool{}
	for _, row := range integrationMapRows(mapSection) {
		caseId, tests := row.caseId, row.tests
		if mappedCaseIds[caseId] {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 repeats row %s", caseId))
		}
		mappedCaseIds[caseId] = true
		if slices.Contains(integrationNonTestCaseIds, caseId) && integrationNonTestPattern.MatchString(tests) {
			continue
		}
		first, rest, more := strings.Cut(tests, ";")
		if integrationEveryTestPattern.MatchString(strings.TrimSpace(first)) {
			if !more {
				continue
			}
			tests = rest
		}
		for reference := range strings.SplitSeq(tests, ",") {
			reference = strings.TrimSpace(reference)
			link := integrationTestReferencePattern.FindStringSubmatch(reference)
			if link == nil {
				findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 row %s has an invalid test reference %q", caseId, reference))
			} else if testAnchors[link[2]] != link[1] {
				findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 row %s names %s at #%s, with no matching test in §10.10", caseId, link[1], link[2]))
			}
		}
	}

	checkedCaseIds := map[string]bool{}
	checkCase := func(caseId string, source string) {
		if !checkedCaseIds[caseId] && !mappedCaseIds[caseId] {
			findings = append(findings, fmt.Sprintf("%s case %s has no row in INTEGRATION.md §10.5", source, caseId))
		}
		checkedCaseIds[caseId] = true
	}
	for _, source := range integrationCaseSources {
		section, _ := integrationSection(documents[source.path], source.heading)
		matches := source.caseIds.FindAllStringSubmatch(section, -1)
		if len(matches) == 0 {
			findings = append(findings, fmt.Sprintf("%s has no case IDs under %s", source.path, strings.TrimSpace(source.heading)))
		}
		for _, match := range matches {
			caseId := match[1]
			if decision, found := strings.CutPrefix(caseId, "[Owner decision "); found {
				decision, _, _ = strings.Cut(decision, "]")
				caseId = "Decision " + decision
			}
			// §22.7 describes S3 and S4 under one bullet each and names their device/member parts.
			if source.heading == "### 22.7 " {
				split := false
				for _, partId := range integrationScenarioPartPattern.FindAllString(match[0], -1) {
					if len(partId) == len(caseId)+1 && strings.HasPrefix(partId, caseId) {
						checkCase(partId, source.path)
						split = true
					}
				}
				if split {
					continue
				}
			}
			checkCase(caseId, source.path)
		}
	}
	for _, caseId := range integrationStandaloneCaseIds {
		checkCase(caseId, "The integration plan")
	}
	return findings
}

// Loads the plan from the module and the designs from the checkout's top on version branches.
func integrationMapDocuments(t *testing.T) map[string]string {
	t.Helper()
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	documents := map[string]string{}
	for _, path := range []string{integrationPlanPath, integrationDesignPath, integrationComputePath, integrationUiPath, integrationLedgerPath} {
		directory := repository.topDirectory
		if path == integrationPlanPath {
			directory = repository.moduleDirectory
		}
		data, err := os.ReadFile(filepath.Join(directory, path))
		if err != nil {
			t.Fatal(err)
		}
		documents[path] = string(data)
	}
	return documents
}

// The live design sources and the planned test definitions account for every mapped case.
func TestIntegrationMapCoversTheDesign(t *testing.T) {
	for _, finding := range integrationMapFindings(integrationMapDocuments(t)) {
		t.Error(finding)
	}
}

// A design case added without a map row and a map link without a planned test both fail the guard.
func TestIntegrationMapFailsOnDesignOrTestDrift(t *testing.T) {
	documents := integrationMapDocuments(t)
	for _, change := range []struct {
		path, before, after, want string
	}{
		{path: integrationDesignPath, before: "**F1. ", after: "**F900. Synthetic flow**\n\n**F1. ", want: "case F900 has no row"},
		{path: integrationComputePath, before: "| CO-19 (1) |", after: "| CO-19 (synthetic) | A new use case | Steps | Status |\n| CO-19 (1) |", want: "case CO-19 (synthetic) has no row"},
		{path: integrationUiPath, before: "> UI-1 ", after: "> UI-900 A new owner statement.\n\n> UI-1 ", want: "case UI-900 has no row"},
		{path: integrationPlanPath, before: "| S3a |", after: "| S900a |", want: "case S3a has no row"},
		{path: integrationPlanPath, before: "##### START-1. ", after: "##### START-900. ", want: "names START-1 at #start-1, with no matching test in §10.10"},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | Repeated flow | [START-1](#start-1), [START-900](#start-1) |\n| F1 |", want: "names START-900 at #start-1, with no matching test in §10.10"},
	} {
		original := documents[change.path]
		modified := strings.Replace(original, change.before, change.after, 1)
		if modified == original {
			t.Fatalf("cannot plant %q in %s", change.before, change.path)
		}
		documents[change.path] = modified
		findings := integrationMapFindings(documents)
		documents[change.path] = original
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.Contains(finding, change.want) }) {
			t.Errorf("change in %s needs a finding containing %q, got %v", change.path, change.want, findings)
		}
	}
}
