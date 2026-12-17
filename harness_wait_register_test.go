//go:build !ios_extension && !sidecar_http && !js

// Appendix K in code (DESIGN-COMPUTE §34.5, D-PAR-1, R-PAR-8; INTEGRATION.md's PAR-14): harness_wait_register.go is
// what Appendix K and its decided amendments generate, and TestHarnessWaitRegisterIsCurrent fails while the two differ, so a
// design change that adds or changes a wait fails here until the register is written again with
//
//	SIDECAR_REGENERATE_WAIT_REGISTER=1 go test -run '^TestHarnessWaitRegisterIsCurrent$' .
//
// which harness_wait.go's go:generate line runs. TestHarnessWaitRowsNamedByTheCode reads the root package's own files:
// every wait literal names a row of the register with that row's cause, every row the code names is a row, and every
// row of a run's work that no code names yet is listed in harnessWaitRowsAwaitingCode with the part of the design whose
// code still waits its own way, which the vet analyzer in check/ holds to its exceptions. A row both named and listed
// fails as stale, so the list only shrinks.

package sidecar

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The rows of Appendix K a run's work waits on whose waits the code makes its own way, not yet through Harness.Wait,
// each with the sections its code lives in. The rows this file's test finds named in the code are not listed.
var harnessWaitRowsAwaitingCode = map[string]string{
	"K-2": "§5.7", "K-3": "§6.3", "K-4": "§5.3, §6.6", "K-5": "§6.4, §34.9",
	"K-9": "§6.6", "K-10": "§6.6", "K-11": "§6.5",
	"K-12": "§6.5", "K-14": "§6.5", "K-15": "§6.5", "K-16": "§6.5",
	"K-21": "§34.6", "K-23": "§34.6, §35.15",
	"K-24": "§34.6", "K-25": "§7.4, §31.6, §34.10", "K-27": "§7.7, §24.5, §34.10",
	"K-28": "§7.7, §11.9, §34.13", "K-31": "§7.8, §20.4",
	"K-34": "§7.10, §20.9", "K-35": "§7.12, §34.11",
	"K-36": "§7.12", "K-37": "§7.12, §46.9", "K-38": "§7.12", "K-39": "§7.12", "K-40": "§7.5, §15.1, §15.2",
	"K-41": "§6.4, §7.12, §15.1", "K-42": "§8.5", "K-43": "§8.5", "K-44": "§11.6, §11.7", "K-45": "§11.7",
	"K-46": "§11.4", "K-47": "§24.7", "K-48": "§11.3, §11.7", "K-49": "§12.8, §16.5", "K-50": "§12.5",
	"K-51": "§15.1, §38, §43.17, §45.12 and the sections they name", "K-52": "§16.6", "K-53": "§16.6",
	"K-60": "§27.4, §27.5", "K-61": "§20.7", "K-62": "§20.7", "K-63": "§20.7", "K-64": "§20.8",
	"K-66": "§21.5", "K-67": "§21.9", "K-68": "§22.4", "K-69": "§23.7", "K-70": "§23.9", "K-71": "§23.9",
	"K-72": "§23.8, §23.11", "K-73": "§25.5", "K-75": "§25.6", "K-76": "§25.7, §30.6",
	"K-77": "§25.8, §23.7", "K-78": "§25.8", "K-79": "§26.6", "K-80": "§26.7", "K-82": "§28.14",
	"K-83": "§29.10, §29.11, §36.12, §41.7, §16.3", "K-84": "§29.10", "K-85": "§29.10",
	"K-87": "§30.5, §46.6", "K-88": "§30.8", "K-89": "§30.9, §46.10", "K-90": "§30.9, §46.10",
	"K-91": "§31.10, §34.10, §42.13", "K-92": "§31.10, §35.7, §42.13", "K-93": "§31.7, §34.10, §35.7, §36.10",
	"K-94": "§34.8", "K-96": "§33.11, §35.11", "K-97": "§35.15, §35.19",
	"K-98": "§35.16", "K-99": "§36.13", "K-100": "§37.15, §37.18", "K-101": "§37.9", "K-102": "§39.15",
	"K-103": "§39.16, §39.18", "K-116": "§41.12", "K-117": "§41.17", "K-118": "§41.12", "K-119": "§41.13",
	"K-122": "§43.7, §43.9", "K-123": "§43.7, §11.6", "K-124": "§43.11, §7.12", "K-125": "§43.12, §16.3",
	"K-126": "§43.11, §43.12, §7.8", "K-127": "§43.14", "K-129": "§44.5, §44.7", "K-130": "§46.9", "K-131": "§46.7",
	"K-132": "DESIGN §15.9.2", "K-133": "DESIGN §15.9.2, §15.10", "K-135": "DESIGN §15.9.2",
	"K-137": "§29.10, §6.6.1", "K-138": "§6.6.1", "K-139": "§49.8", "K-140": "§50.7",
}

// One row of Appendix K as the design writes it.
type testHarnessWaitDesignRow struct {
	row        string
	wait       string
	holds      string
	deadline   string
	atDeadline string
	cause      string
}

// A table row's cells, split at the bars outside backquotes.
func testHarnessWaitCells(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	cells := []string{}
	var cell strings.Builder
	quoted := false
	for _, r := range line {
		switch {
		case r == '`':
			quoted = !quoted
			cell.WriteRune(r)
		case r == '|' && !quoted:
			cells = append(cells, strings.TrimSpace(cell.String()))
			cell.Reset()
		default:
			cell.WriteRune(r)
		}
	}
	return append(cells, strings.TrimSpace(cell.String()))
}

// Until the decided amendments fold into Appendix K, apply their tables
// in order. A replacement must quote the exact base row. The folded text
// wins once the amendment index marks the corresponding entry folded.
func testHarnessWaitAmendments(t *testing.T, appendix string) []string {
	t.Helper()
	amendments, err := os.ReadFile("DESIGN-SECOND-PASS.md")
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]int{
		"K-136": 20, "K-4": 21, "K-5": 21, "K-7": 21, "K-137": 21, "K-138": 21, "K-139": 24, "K-140": 25,
	}
	folded := map[int]bool{}
	lines := strings.Split(appendix, "\n")
	index := map[string]int{}
	for i, line := range lines {
		if strings.HasPrefix(line, "| K-") {
			index[testHarnessWaitCells(line)[0]] = i
		}
	}
	quoted := map[string]bool{}
	for _, line := range strings.Split(string(amendments), "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		if !strings.HasPrefix(line, "| K-") {
			if strings.HasSuffix(strings.TrimSpace(line), "| folded |") {
				id, err := strconv.Atoi(testHarnessWaitCells(line)[0])
				if err == nil {
					folded[id] = true
				}
			}
			continue
		}
		row := testHarnessWaitCells(line)[0]
		entry, ok := entries[row]
		if !ok {
			t.Fatalf("an amendment to %s has no entry number in the register generator", row)
		}
		if folded[entry] {
			continue
		}
		position, held := index[row]
		switch {
		case !held:
			index[row] = len(lines)
			lines = append(lines, line)
		case lines[position] == line:
			quoted[row] = true
		case quoted[row]:
			lines[position] = line
			delete(quoted, row)
		default:
			t.Fatalf("entry %d changes %s without quoting its current row", entry, row)
		}
	}
	for row := range entries {
		if _, ok := index[row]; !ok {
			t.Fatalf("neither Appendix K nor its amendments supply %s", row)
		}
	}
	return lines
}

// Appendix K's rows from DESIGN-COMPUTE.md, in its order, refusing a row that does not read.
func testHarnessWaitDesignRows(t *testing.T) []*testHarnessWaitDesignRow {
	t.Helper()
	design, err := os.ReadFile("DESIGN-COMPUTE.md")
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(design, []byte("\n## Appendix K. The waits register\n"))
	if start < 0 {
		t.Fatal("DESIGN-COMPUTE.md has no Appendix K")
	}
	appendix := design[start+1:]
	if end := bytes.Index(appendix[1:], []byte("\n## ")); 0 <= end {
		appendix = appendix[:end+1]
	}
	rows := []*testHarnessWaitDesignRow{}
	seen := map[string]bool{}
	for _, line := range testHarnessWaitAmendments(t, string(appendix)) {
		if !strings.HasPrefix(line, "| K-") {
			continue
		}
		cells := testHarnessWaitCells(line)
		if len(cells) != 9 {
			t.Fatalf("Appendix K's row %q has %d cells, not 9", cells[0], len(cells))
		}
		if seen[cells[0]] || !regexp.MustCompile(`^K-[1-9][0-9]*$`).MatchString(cells[0]) {
			t.Fatalf("Appendix K's row %q is repeated or not named K-n", cells[0])
		}
		seen[cells[0]] = true
		rows = append(rows, &testHarnessWaitDesignRow{row: cells[0], wait: cells[1], holds: cells[3], deadline: cells[5],
			atDeadline: cells[6], cause: cells[7]})
	}
	if len(rows) == 0 {
		t.Fatal("Appendix K has no rows")
	}
	return rows
}

// The Go constant of a cause, or "" for outside and any cause §34.5 does not name.
func testHarnessWaitCauseName(cause string) string {
	switch HarnessWaitCause(cause) {
	case HarnessWaitPerson, HarnessWaitApproval, HarnessWaitJob, HarnessWaitAgent, HarnessWaitProvider, HarnessWaitStore,
		HarnessWaitSession, HarnessWaitDevice, HarnessWaitKey, HarnessWaitHost:
		return "HarnessWait" + strings.ToUpper(cause[:1]) + cause[1:]
	}
	return ""
}

// harness_wait_register.go as rows generate it: every row but those of cause outside.
func testHarnessWaitRegisterSource(t *testing.T, rows []*testHarnessWaitDesignRow) []byte {
	t.Helper()
	var source strings.Builder
	source.WriteString("//go:build !ios_extension && !sidecar_http\n\n")
	source.WriteString("// Code generated from Appendix K and its decided amendments by TestHarnessWaitRegisterIsCurrent. DO NOT EDIT.\n\n")
	source.WriteString("package sidecar\n\n")
	source.WriteString("// Appendix K's rows of a run's work, by id (§34.5); its rows of cause outside, which hold the build, are left out.\n")
	source.WriteString("var harnessWaitRegister = map[string]*harnessWaitRow{\n")
	for _, row := range rows {
		if row.cause == "outside" {
			continue
		}
		cause := testHarnessWaitCauseName(row.cause)
		if cause == "" {
			t.Fatalf("Appendix K's %s has the cause %q, which §34.5 does not name", row.row, row.cause)
		}
		atDeadline := row.atDeadline
		if atDeadline == "—" {
			atDeadline = ""
		}
		fmt.Fprintf(&source, "\t%s: {row: %s, cause: %s, wait: %s, holds: %s, deadline: %s, atDeadline: %s, none: %t},\n",
			strconv.Quote(row.row), strconv.Quote(row.row), cause, strconv.Quote(row.wait), strconv.Quote(row.holds),
			strconv.Quote(row.deadline), strconv.Quote(atDeadline), strings.HasPrefix(row.deadline, "none"))
	}
	source.WriteString("}\n")
	formatted, err := format.Source([]byte(source.String()))
	if err != nil {
		t.Fatal(err)
	}
	return formatted
}

// harness_wait_register.go is what Appendix K generates; with SIDECAR_REGENERATE_WAIT_REGISTER=1 this writes it instead.
// Every row says what happens at its deadline or why it has none (R-PAR-6).
func TestHarnessWaitRegisterIsCurrent(t *testing.T) {
	rows := testHarnessWaitDesignRows(t)
	for _, row := range rows {
		if row.deadline == "" || row.deadline == "—" {
			t.Errorf("Appendix K's %s names no deadline", row.row)
		}
		if strings.HasPrefix(row.deadline, "none") && !strings.HasPrefix(row.deadline, "none: ") &&
			!strings.HasPrefix(row.deadline, "none by default: ") && !strings.HasPrefix(row.deadline, "none where") {
			t.Errorf("Appendix K's %s has no deadline and does not say why: %q", row.row, row.deadline)
		}
	}
	generated := testHarnessWaitRegisterSource(t, rows)
	if os.Getenv("SIDECAR_REGENERATE_WAIT_REGISTER") == "1" {
		if err := os.WriteFile("harness_wait_register.go", generated, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	current, err := os.ReadFile("harness_wait_register.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, generated) {
		t.Fatal("harness_wait_register.go differs from DESIGN-COMPUTE.md's Appendix K; run go generate")
	}
}

// The rows the root package's own files name: each "K-n" string literal of a non-test file but the register's.
// Check static fields as they are read. Wait also checks fields computed at runtime.
func testHarnessWaitRowsNamed(t *testing.T) map[string][]string {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	causes := map[string]HarnessWaitCause{}
	for _, cause := range []HarnessWaitCause{HarnessWaitPerson, HarnessWaitApproval, HarnessWaitJob, HarnessWaitAgent,
		HarnessWaitProvider, HarnessWaitStore, HarnessWaitSession, HarnessWaitDevice, HarnessWaitKey, HarnessWaitHost} {
		causes[testHarnessWaitCauseName(string(cause))] = cause
	}
	holds := map[string]HarnessWaitHolds{
		"HarnessWaitHoldsCall":    HarnessWaitHoldsCall,
		"HarnessWaitHoldsAgent":   HarnessWaitHoldsAgent,
		"HarnessWaitHoldsRun":     HarnessWaitHoldsRun,
		"HarnessWaitHoldsSession": HarnessWaitHoldsSession,
	}
	rowPattern := regexp.MustCompile(`^K-[1-9][0-9]*$`)
	named := map[string][]string{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") || path == "harness_wait_register.go" || path == "harness_wait.go" {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(source, []byte(`"K-`)) {
			continue
		}
		fileSet := token.NewFileSet()
		syntax, err := parser.ParseFile(fileSet, path, source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(syntax, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.BasicLit:
				if typed.Kind == token.STRING {
					if value, err := strconv.Unquote(typed.Value); err == nil && rowPattern.MatchString(value) {
						named[value] = append(named[value], fileSet.Position(typed.Pos()).String())
					}
				}
			case *ast.CompositeLit:
				name, ok := typed.Type.(*ast.Ident)
				if !ok || name.Name != "HarnessWait" {
					return true
				}
				at := fileSet.Position(typed.Pos()).String()
				var row string
				var cause HarnessWaitCause
				var held HarnessWaitHolds
				var atDeadline string
				var hasCause, hasHolds, hasDeadline, hasOn bool
				for _, element := range typed.Elts {
					field, ok := element.(*ast.KeyValueExpr)
					if !ok {
						t.Errorf("%s: a HarnessWait literal without field names", at)
						continue
					}
					key, _ := field.Key.(*ast.Ident)
					switch {
					case key == nil:
					case key.Name == "Row":
						if literal, ok := field.Value.(*ast.BasicLit); ok {
							row, _ = strconv.Unquote(literal.Value)
						}
					case key.Name == "Cause":
						hasCause = true
						if constant, ok := field.Value.(*ast.Ident); ok {
							cause = causes[constant.Name]
						}
					case key.Name == "Holds":
						hasHolds = true
						if constant, ok := field.Value.(*ast.Ident); ok {
							held = holds[constant.Name]
						}
					case key.Name == "Deadline":
						hasDeadline = true
					case key.Name == "Default":
						if literal, ok := field.Value.(*ast.BasicLit); ok {
							atDeadline, _ = strconv.Unquote(literal.Value)
						}
					case key.Name == "On":
						hasOn = true
					}
				}
				if !hasCause || !hasHolds || !hasOn {
					t.Errorf("%s: a wait must name Cause, Holds and On", at)
				}
				if row == "" {
					return true
				}
				registered, ok := harnessWaitRegister[row]
				if !ok {
					t.Errorf("%s: no row %s", at, row)
					return true
				}
				if cause != "" && registered.cause != cause {
					t.Errorf("%s: %s has cause %s, want %s", at, row, cause, registered.cause)
				}
				if held != "" && !registered.allows(held) {
					t.Errorf("%s: %s cannot hold %s", at, row, held)
				}
				if !hasDeadline && !registered.none && !registered.eventDeadline() {
					t.Errorf("%s: %s needs a deadline", at, row)
				}
				if atDeadline != "" && atDeadline != registered.atDeadline {
					t.Errorf("%s: %s has default %q, want %q", at, row, atDeadline, registered.atDeadline)
				}
			}
			return true
		})
	}
	return named
}

// Every row the code names is a row of a run's work in Appendix K, and every such row is named by the code or listed as
// waiting its own way still, never both.
func TestHarnessWaitRowsNamedByTheCode(t *testing.T) {
	named := testHarnessWaitRowsNamed(t)
	for row, at := range named {
		if _, ok := harnessWaitRegister[row]; !ok {
			t.Errorf("%s names %s, which is no row of a run's work in Appendix K", strings.Join(at, ", "), row)
		}
		if _, awaiting := harnessWaitRowsAwaitingCode[row]; awaiting {
			t.Errorf("%s is named by the code (%s) and still listed as awaiting it", row, at[0])
		}
	}
	rows := []string{}
	for row := range harnessWaitRegister {
		rows = append(rows, row)
	}
	slices.Sort(rows)
	for _, row := range rows {
		_, awaiting := harnessWaitRowsAwaitingCode[row]
		if len(named[row]) == 0 && !awaiting {
			t.Errorf("Appendix K's %s is named by no wait of the code and not listed as awaiting one", row)
		}
	}
	for row := range harnessWaitRowsAwaitingCode {
		if _, ok := harnessWaitRegister[row]; !ok {
			t.Errorf("harnessWaitRowsAwaitingCode lists %s, which is no row of a run's work in Appendix K", row)
		}
	}
}
