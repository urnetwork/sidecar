//go:build sidecar_check

// INTEGRATION.md §10.8's guard reads design case IDs and planned test definitions. The results of
// running those tests belong in DESIGN-E2E-COVERAGE.md.

package check

import (
	"fmt"
	"iter"
	"maps"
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
	integrationPlanHeading  = "## 10. "
	integrationMapHeading   = "### 10.5 "
	integrationTestsHeading = "### 10.10 "
	integrationTestIdSyntax = `[A-Z][A-Z0-9-]*-[0-9]+`
	integrationLinkSyntax   = `\[(` + integrationTestIdSyntax + `)\]\(#([^()\s]+)\)`
)

// The source of each group of use cases and the syntax that gives them their IDs.
type integrationCaseSource struct {
	path    string
	heading string
	caseIds *regexp.Regexp
}

var integrationCaseSources = []integrationCaseSource{
	{path: integrationDesignPath, heading: "### 3.7 ", caseIds: regexp.MustCompile(`(?m)^ {0,3}\*\*(F[0-9]+)\.`)},
	{path: integrationDesignPath, heading: "### 22.7 ", caseIds: regexp.MustCompile(`(?m)^ {0,3}- \*\*(S[0-9]+[a-z]?)\*\*[^\n]*`)},
	{path: integrationComputePath, heading: "### 3.4 ", caseIds: regexp.MustCompile(`(?m)^ {0,3}(?:\|[ \t]*)?(CF-[0-9]+)(?:[ \t]+[^|\n]*)?\|`)},
	{path: integrationComputePath, heading: "## Owner statements", caseIds: regexp.MustCompile(`(?m)^ {0,3}(?:\|[ \t]*)?(CO-[0-9]+)[ \t]*\|`)},
	{path: integrationComputePath, heading: "## Appendix F.", caseIds: regexp.MustCompile(`(?m)^ {0,3}(?:\|[ \t]*)?(CO-[0-9]+(?: \([^)\n]+\))?|\[Owner decision [0-9]+\]\([^)\n]*\))[ \t]*\|`)},
	{path: integrationUiPath, heading: "## Owner statements", caseIds: regexp.MustCompile(`(?m)^ {0,3}>[ \t]*(UI-[0-9]+)\b`)},
	{path: integrationLedgerPath, heading: "## Community local storage", caseIds: regexp.MustCompile(`(?m)^ {0,3}(?:\|[ \t]*)?(L[0-9]+)(?:[ \t]+[^|\n]*)?\|`)},
	{path: integrationLedgerPath, heading: "## Cloud setup wizard", caseIds: regexp.MustCompile(`(?m)^ {0,3}(?:\|[ \t]*)?(CW[0-9]+)(?:[ \t]+[^|\n]*)?\|`)},
	{path: integrationPlanPath, heading: "## Appendix A:", caseIds: regexp.MustCompile(`(?m)^ {0,3}### (CTEST-M[0-9]+-[0-9]+):`)},
}

// §10.5 selects these numbered decisions as use cases in their own right. DESIGN.md's numbered
// decision table also includes implementation details that are covered by the cases above.
var integrationStandaloneCaseIds = []string{
	"Decision 778", "Decision 811", "Decision 812", "Decision 813", "Decision 816", "Decision 817",
	"Decision 818", "Decision 819", "Decision 820", "Decision 821",
	"CTEST-M12-03", "TestE2eBlogger", "TestE2eItBridge",
}

// The cases §10.1 identifies as process, umbrella, marketing or outside the designs still need rows.
var integrationNonTestCaseIds = []string{"CO-13", "CO-14", "CO-44", "UI-5", "UI-18", "UI-19", "UI-22", "UI-38", "UI-39", "UI-42"}

var (
	integrationScenarioPartPattern  = regexp.MustCompile(`\bS[0-9]+[a-z]\b`)
	integrationTestPattern          = regexp.MustCompile(`(?m)^ {0,3}<a id="([^"\s]+)"></a>[ \t]*\n(?:[ \t]*\n)*^ {0,3}##### (` + integrationTestIdSyntax + `)\. \S`)
	integrationTestReferencePattern = regexp.MustCompile(`^` + integrationLinkSyntax + `$`)
	integrationEmbeddedLinkPattern  = regexp.MustCompile(integrationLinkSyntax)
	integrationEveryTestPattern     = regexp.MustCompile(`^every test(?: \([^)]*\))?$`)
	integrationNonTestPattern       = regexp.MustCompile(`^\*not a test: .+\*$`)
	integrationTableDividerPattern  = regexp.MustCompile(`^:?-+:?$`)
)

// Ignores example and commented-out Markdown, keeping a nonblank line so a hidden block cannot
// join an unrelated anchor and title. The rendered design and plan use atx headings and tables.
func integrationMarkupLines(document string) iter.Seq[string] {
	return func(yield func(string) bool) {
		fence := ""
		inComment := false
		for line := range strings.SplitSeq(document, "\n") {
			line = strings.TrimSuffix(line, "\r")
			markup := strings.TrimLeft(line, " ")
			indented := strings.TrimSpace(markup) != "" && (len(line)-len(markup) > 3 || strings.HasPrefix(markup, "\t"))
			switch {
			case fence != "":
				if !indented && strings.HasPrefix(markup, fence) && strings.TrimSpace(strings.TrimLeft(markup, fence[:1])) == "" {
					fence = ""
				}
				line = "."
			case inComment:
				inComment = !strings.Contains(markup, "-->")
				line = "."
			case !indented && strings.HasPrefix(markup, "<!--"):
				inComment = !strings.Contains(markup, "-->")
				line = "."
			case !indented && (strings.HasPrefix(markup, "```") || strings.HasPrefix(markup, "~~~")):
				fence = markup[:len(markup)-len(strings.TrimLeft(markup, markup[:1]))]
				line = "."
			}
			if !yield(line) {
				return
			}
		}
	}
}

// Finds the body under a Markdown heading up to the next heading of the same or higher level.
func integrationSection(document string, heading string) (string, bool) {
	level, _, _ := strings.Cut(heading, " ")
	var section strings.Builder
	found := false
	for line := range integrationMarkupLines(document) {
		title := strings.TrimLeft(line, " ")
		if len(line)-len(title) > 3 {
			title = line
		}
		if !found {
			found = strings.HasPrefix(title, heading)
			continue
		}
		marks, _, hasTitle := strings.Cut(title, " ")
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
	table  string
	caseId string
	tests  string
}

// Reads pipe-delimited cells with optional outer pipes, leaving an escaped pipe in its cell.
func integrationMapCells(line string) []string {
	markup := strings.TrimLeft(line, " ")
	if len(line)-len(markup) > 3 || strings.HasPrefix(markup, "\t") {
		return nil
	}
	line = strings.TrimSpace(markup)
	cells := []string{}
	start := 1
	if !strings.HasPrefix(line, "|") {
		start = 0
	}
	hasPipe := start == 1
	escaped := false
	for index := start; index < len(line); index++ {
		if line[index] == '|' && !escaped {
			cells = append(cells, strings.TrimSpace(line[start:index]))
			start = index + 1
			hasPipe = true
		}
		escaped = line[index] == '\\' && !escaped
	}
	if !hasPipe {
		return nil
	}
	if start < len(line) {
		cells = append(cells, strings.TrimSpace(line[start:]))
	}
	return cells
}

// Reads §10.5's two- and three-column tables in document order. A pipe-delimited line in a note
// does not cover a case if it isn't under a table header and its divider.
func integrationMapRows(section string) ([]integrationMapRow, []string) {
	rows := []integrationMapRow{}
	findings := []string{}
	var headerCells []string
	columns := 0
	for line := range strings.SplitSeq(section, "\n") {
		cells := integrationMapCells(line)
		if len(cells) == 0 {
			headerCells = nil
			columns = 0
			continue
		}
		if columns == 0 {
			if len(cells) == len(headerCells) && !slices.ContainsFunc(cells, func(cell string) bool {
				return !integrationTableDividerPattern.MatchString(cell)
			}) {
				columns = len(cells)
			} else if (len(cells) == 2 || len(cells) == 3) && cells[len(cells)-1] == "Tests" {
				headerCells = cells
			} else {
				headerCells = nil
			}
			continue
		}
		caseId := strings.Trim(cells[0], "`")
		if len(cells) != columns || caseId == "" {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 has a malformed %s row %q", headerCells[0], line))
			continue
		}
		if strings.HasPrefix(caseId, "CTEST-") {
			caseId = strings.TrimSuffix(caseId, " (done)")
		}
		rows = append(rows, integrationMapRow{table: headerCells[0], caseId: caseId, tests: cells[columns-1]})
	}
	return rows, findings
}

// Indexes the explicit case ids at their sources, not in the map or in a test's prose.
func integrationDesignCases(documents map[string]string) (map[string]string, []string) {
	caseIdSources := map[string]string{}
	findings := []string{}
	rememberCase := func(caseId, source string) {
		if _, exists := caseIdSources[caseId]; !exists {
			caseIdSources[caseId] = source
		}
	}
	for _, source := range integrationCaseSources {
		section, _ := integrationSection(documents[source.path], source.heading)
		matches := source.caseIds.FindAllStringSubmatchIndex(section, -1)
		if len(matches) == 0 {
			findings = append(findings, fmt.Sprintf("%s has no case IDs under %s", source.path, strings.TrimSpace(source.heading)))
		}
		for _, match := range matches {
			caseId := section[match[2]:match[3]]
			if decision, found := strings.CutPrefix(caseId, "[Owner decision "); found {
				decision, _, _ = strings.Cut(decision, "]")
				caseId = "Decision " + decision
			}
			// S3 and S4 each have one bullet with ids for its device and member forms. Continuation
			// lines can name further forms without creating a new bullet.
			if source.heading == "### 22.7 " {
				bullet := section[match[0]:match[1]]
				indent := len(bullet) - len(strings.TrimLeft(bullet, " "))
				end := match[1]
				for line := range strings.SplitSeq(strings.TrimPrefix(section[end:], "\n"), "\n") {
					text := strings.TrimLeft(line, " ")
					if text == "" || len(line)-len(text) < indent+2 {
						break
					}
					end += 1 + len(line)
				}
				split := false
				for _, partId := range integrationScenarioPartPattern.FindAllString(section[match[0]:end], -1) {
					if len(partId) == len(caseId)+1 && strings.HasPrefix(partId, caseId) {
						rememberCase(partId, source.path)
						split = true
					}
				}
				if split {
					continue
				}
			}
			rememberCase(caseId, source.path)
		}
	}
	for _, caseId := range integrationStandaloneCaseIds {
		rememberCase(caseId, "The integration plan")
	}
	return caseIdSources, findings
}

// Checks that the coverage table's cells name planned definitions and that each design case has a row.
func integrationMapFindings(documents map[string]string) []string {
	planSection, foundPlan := integrationSection(documents[integrationPlanPath], integrationPlanHeading)
	if !foundPlan {
		return []string{"INTEGRATION.md lacks §10"}
	}
	mapSection, foundMap := integrationSection(planSection, integrationMapHeading)
	if !foundMap {
		return []string{"INTEGRATION.md lacks §10.5"}
	}
	testsSection, foundTests := integrationSection(planSection, integrationTestsHeading)
	if !foundTests {
		return []string{"INTEGRATION.md lacks §10.10"}
	}
	caseIdSources, findings := integrationDesignCases(documents)
	testAnchors := map[string]string{}
	testIdAnchors := map[string]string{}
	for _, definition := range integrationTestPattern.FindAllStringSubmatch(testsSection, -1) {
		anchor, testId := definition[1], definition[2]
		if otherTestId, repeated := testAnchors[anchor]; repeated {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.10 repeats anchor #%s for %s and %s", anchor, otherTestId, testId))
		}
		if otherAnchor, repeated := testIdAnchors[testId]; repeated {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.10 repeats test %s at #%s and #%s", testId, otherAnchor, anchor))
		}
		testAnchors[anchor] = testId
		testIdAnchors[testId] = anchor
	}
	if len(testAnchors) == 0 {
		findings = append(findings, "INTEGRATION.md §10.10 has no planned test definitions")
	}
	checkReference := func(caseId, testId, anchor string) {
		if testAnchors[anchor] != testId {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 row %s names %s at #%s, with no matching test in §10.10", caseId, testId, anchor))
		}
	}

	mappedCaseIds := map[string]bool{}
	rows, rowFindings := integrationMapRows(mapSection)
	findings = append(findings, rowFindings...)
	for _, row := range rows {
		caseId, tests := row.caseId, row.tests
		if mappedCaseIds[caseId] {
			findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 repeats row %s", caseId))
		}
		mappedCaseIds[caseId] = true
		if slices.Contains(integrationNonTestCaseIds, caseId) && integrationNonTestPattern.MatchString(tests) {
			for _, link := range integrationEmbeddedLinkPattern.FindAllStringSubmatch(tests, -1) {
				checkReference(caseId, link[1], link[2])
			}
			continue
		}
		first, rest, more := strings.Cut(tests, ";")
		if integrationEveryTestPattern.MatchString(strings.TrimSpace(first)) {
			// CO-39 and the promises describe conditions shared by the suite, not individual use cases.
			if caseId != "CO-39" && (row.table != "Promise" || caseIdSources[caseId] != "") {
				findings = append(findings, fmt.Sprintf("INTEGRATION.md §10.5 row %s needs named test references, not every test", caseId))
			}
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
			} else {
				checkReference(caseId, link[1], link[2])
			}
		}
	}

	for _, caseId := range slices.Sorted(maps.Keys(caseIdSources)) {
		if !mappedCaseIds[caseId] {
			findings = append(findings, fmt.Sprintf("%s case %s has no row in INTEGRATION.md §10.5", caseIdSources[caseId], caseId))
		}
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

// A fenced example and a detached pipe line are not map rows. Ordinary Markdown table variants are.
func TestIntegrationMapReadsVisibleTableRows(t *testing.T) {
	document := "### 10.5 The map\r\n\r\n" +
		"| F900 | Detached | [START-900](#start-900) |\r\n\r\n" +
		"~~~markdown\r\n### 10.6 Example heading\r\n" +
		"| Case | Meaning | Tests |\r\n|---|---|---|\r\n| F901 | Example | [START-900](#start-900) |\r\n~~~~\r\n\r\n" +
		"<!--\r\n### 10.6 Hidden heading\r\n    -->\r\n\r\n" +
		"Case | Meaning | Tests\r\n:--- | :---: | ---:\r\nF902 | A \\| B | [START-1](#start-1)\r\n\r\n" +
		"### 10.6 Another section\r\n| Case | Meaning | Tests |\r\n|---|---|---|\r\n| F903 | Other section | [START-900](#start-900) |\r\n"
	section, found := integrationSection(document, integrationMapHeading)
	if !found {
		t.Fatal("no §10.5 in synthetic plan")
	}
	rows, findings := integrationMapRows(section)
	wantRows := []integrationMapRow{{table: "Case", caseId: "F902", tests: "[START-1](#start-1)"}}
	if len(findings) != 0 || !slices.Equal(rows, wantRows) {
		t.Errorf("rows = %v, findings = %v, want rows %v and no findings", rows, findings, wantRows)
	}
}

// A design case added without a map row and a map link without a planned test both fail the guard.
func TestIntegrationMapFailsOnDesignOrTestDrift(t *testing.T) {
	documents := integrationMapDocuments(t)
	for _, change := range []struct {
		path, before, after, want string
	}{
		{path: integrationDesignPath, before: "**F1. ", after: "**F900. Synthetic flow**\n\n**F1. ", want: "case F900 has no row"},
		{path: integrationDesignPath, before: "\n- **S4** (F9, remove):", after: "\n  A third form S3c covers a new use case.\n- **S4** (F9, remove):", want: "case S3c has no row"},
		{path: integrationComputePath, before: "| CF-1 Local inference |", after: "CF-900 Synthetic flow | Path | Owner\n| CF-1 Local inference |", want: "case CF-900 has no row"},
		{path: integrationComputePath, before: "| CO-1 |", after: "| CO-900 | A new owner statement | Section |\n| CO-1 |", want: "case CO-900 has no row"},
		{path: integrationComputePath, before: "| CO-19 (1) |", after: "| CO-19 (synthetic) | A new use case | Steps | Status |\n| CO-19 (1) |", want: "case CO-19 (synthetic) has no row"},
		{path: integrationComputePath, before: "| CO-19 (1) |", after: "| [Owner decision 900](DESIGN.md#od-900) | A new use case | Steps | Status |\n| CO-19 (1) |", want: "case Decision 900 has no row"},
		{path: integrationUiPath, before: "> UI-1 ", after: "> UI-900 A new owner statement.\n\n> UI-1 ", want: "case UI-900 has no row"},
		{path: integrationLedgerPath, before: "| L1 A device keeps its own island |", after: "| L900 Synthetic storage case | A test | Evidence |\n| L1 A device keeps its own island |", want: "case L900 has no row"},
		{path: integrationLedgerPath, before: "| CW1 Create a cloud indexer |", after: "| CW900 Synthetic wizard case | A test | Evidence |\n| CW1 Create a cloud indexer |", want: "case CW900 has no row"},
		{path: integrationPlanPath, before: "### CTEST-M12-05:", after: "### CTEST-M90-01: A new compute task\n\n### CTEST-M12-05:", want: "case CTEST-M90-01 has no row"},
		{path: integrationPlanPath, before: "| S3a |", after: "| S900a |", want: "case S3a has no row"},
		{path: integrationPlanPath, before: "| CO-56 |", after: "| CO-900 |", want: "case CO-56 has no row"},
		{path: integrationPlanPath, before: "| UI-27 |", after: "| UI-900 |", want: "case UI-27 has no row"},
		{path: integrationPlanPath, before: "| Decision 821 |", after: "| Decision 900 |", want: "case Decision 821 has no row"},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | Missing link | |\n| F900 |", want: `row F1 has an invalid test reference ""`},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | No concrete test | every test |\n| F900 |", want: "row F1 needs named test references"},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | Unjustified exception | *not a test: synthetic* |\n| F900 |", want: "row F1 has an invalid test reference"},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | Extra column | [START-900](#start-900) | [START-1](#start-1) |\n| F900 |", want: "malformed Case row"},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | Original case repeated | [START-1](#start-1) |\n| F1 |", want: "repeats row F1"},
		{path: integrationPlanPath, before: "| F1 |", after: "| F1 | Repeated flow | [START-1](#start-1), [START-900](#start-1) |\n| F1 |", want: "names START-900 at #start-1, with no matching test in §10.10"},
		{path: integrationPlanPath, before: "*not a test: a process statement*", after: "*not a test: [START-900](#start-900)*", want: "row CO-13 names START-900"},
		{path: integrationPlanPath, before: "every test (10.3, 1 and 2); [HOME-1](#home-1)", after: "every test (10.3, 1 and 2); [HOME-900](#home-900)", want: `row "Private from us": sessions stay with their author, storage holds no key names HOME-900`},
		{path: integrationPlanPath, before: `| "End-to-end encrypted" | every test (10.3, 1) |`, after: `| "End-to-end encrypted" | [START-900](#start-900)`, want: `row "End-to-end encrypted" names START-900`},
		{path: integrationPlanPath, before: "| storage | Encrypted versioned storage |", after: "| storage | Synthetic | [START-900](#start-900) |\n| more storage | Encrypted versioned storage |", want: "row storage names START-900"},
		{path: integrationPlanPath, before: "| ur.io/app and the team console |", after: "| ur.io/app and the team console | [START-900](#start-900) |\n| another surface |", want: "row ur.io/app and the team console names START-900"},
		{path: integrationPlanPath, before: "##### START-1. ", after: "##### START-900. ", want: "names START-1 at #start-1, with no matching test in §10.10"},
		{path: integrationPlanPath, before: `<a id="start-1"></a>`, after: `<a id="start-900"></a>`, want: "names START-1 at #start-1, with no matching test in §10.10"},
		{path: integrationPlanPath, before: `<a id="start-1"></a>`, after: "~~~markdown\n<a id=\"start-1\"></a>\n\n##### START-1. Example only\n~~~\n<a id=\"start-900\"></a>", want: "names START-1 at #start-1, with no matching test in §10.10"},
		{path: integrationPlanPath, before: `<a id="start-1"></a>`, after: "<!--\n<a id=\"start-1\"></a>\n\n##### START-1. Hidden definition\n-->\n<a id=\"start-900\"></a>", want: "names START-1 at #start-1, with no matching test in §10.10"},
		{path: integrationPlanPath, before: `<a id="start-1"></a>`, after: "<a id=\"start-900\"></a>\n\n##### START-1. Duplicate definition\n\n<a id=\"start-1\"></a>", want: "repeats test START-1"},
		{path: integrationPlanPath, before: `<a id="start-1"></a>`, after: "<a id=\"start-1\"></a>\n\n##### START-900. Duplicate anchor\n\n<a id=\"start-1\"></a>", want: "repeats anchor #start-1"},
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
