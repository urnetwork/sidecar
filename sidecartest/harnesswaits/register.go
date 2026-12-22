// Appendix K read as the design writes it, and the code's waits held to it.
package harnesswaits

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// CauseOutside is the cause of a row that holds the build and not a run, which no code names (§34.5).
const CauseOutside = "outside"

// Causes are the causes a run's wait may have (§34.5).
var Causes = []string{"person", "approval", "job", "agent", "provider", "store", "session", "device", "key", "host"}

// RowsAwaitingCode are the rows of Appendix K a run's work waits on whose waits the code makes its own way, not yet
// through Harness.Wait, each with the sections its code lives in. A row both named by the code and listed fails as
// stale, so the list only shrinks.
var RowsAwaitingCode = map[string]string{
	"K-2": "§5.7", "K-3": "§6.3", "K-4": "§5.3, §6.6",
	"K-9": "§6.6", "K-11": "§6.5",
	"K-12": "§6.5", "K-14": "§6.5", "K-15": "§6.5", "K-16": "§6.5",
	"K-27": "§7.7, §24.5, §34.10",
	"K-31": "§7.8, §20.4",
	"K-34": "§7.10, §20.9",
	"K-36": "§7.12", "K-37": "§7.12, §46.9", "K-39": "§7.12",
	"K-41": "§6.4, §7.12, §15.1", "K-42": "§8.5", "K-43": "§8.5", "K-44": "§11.6, §11.7", "K-45": "§11.7",
	"K-46": "§11.4", "K-47": "§24.7", "K-48": "§11.3, §11.7", "K-49": "§12.8, §16.5", "K-50": "§12.5",
	"K-51": "§15.1, §38, §43.17, §45.12 and the sections they name", "K-52": "§16.6", "K-53": "§16.6",
	"K-60": "§27.4, §27.5", "K-61": "§20.7", "K-62": "§20.7", "K-63": "§20.7", "K-64": "§20.8",
	"K-66": "§21.5", "K-67": "§21.9", "K-68": "§22.4", "K-69": "§23.7", "K-70": "§23.9", "K-71": "§23.9",
	"K-72": "§23.8, §23.11", "K-73": "§25.5", "K-75": "§25.6", "K-76": "§25.7, §30.6",
	"K-77": "§25.8, §23.7", "K-78": "§25.8", "K-79": "§26.6", "K-80": "§26.7", "K-82": "§28.14",
	"K-83": "§29.10, §29.11, §36.12, §41.7, §16.3", "K-84": "§29.10", "K-85": "§29.10",
	"K-87": "§30.5, §46.6", "K-88": "§30.8", "K-89": "§30.9, §46.10", "K-90": "§30.9, §46.10",
	"K-93": "§31.7, §34.10, §35.7, §36.10",
	"K-94": "§34.8", "K-96": "§33.11, §35.11", "K-99": "§36.13", "K-101": "§37.9",
	"K-116": "§41.12", "K-117": "§41.17", "K-118": "§41.12", "K-119": "§41.13",
	"K-122": "§43.7, §43.9", "K-123": "§43.7, §11.6", "K-124": "§43.11, §7.12", "K-125": "§43.12, §16.3",
	"K-126": "§43.11, §43.12, §7.8", "K-127": "§43.14", "K-129": "§44.5, §44.7", "K-130": "§46.9", "K-131": "§46.7",
	"K-132": "DESIGN §15.9.2", "K-133": "DESIGN §15.9.2, §15.10", "K-135": "DESIGN §15.9.2",
}

// Row is one row of Appendix K, or of a decided amendment to it, its cells as the design writes them.
type Row struct {
	Id       string
	Wait     string
	Holds    string
	Deadline string
	// what happens at the deadline
	Default string
	Cause   string
}

// The amendments' entries in DESIGN-SECOND-PASS.md that add or change a row, until the design folds them in.
var amendedRowEntries = map[string]int{
	"K-136": 20, "K-4": 21, "K-5": 21, "K-7": 21, "K-137": 21, "K-138": 21, "K-139": 24, "K-140": 25,
}

// A row's name.
var rowIdPattern = regexp.MustCompile(`^K-[1-9][0-9]*$`)

// A table row's cells, split at the bars outside backquotes.
func rowCells(line string) []string {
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

// The appendix's lines with the decided amendments' rows applied in order. A replacement must quote the exact row it
// changes. The folded text wins once the amendment index marks the corresponding entry folded.
func amendedLines(appendix string, amendments string) ([]string, error) {
	folded := map[int]bool{}
	lines := strings.Split(appendix, "\n")
	index := map[string]int{}
	for i, line := range lines {
		if strings.HasPrefix(line, "| K-") {
			index[rowCells(line)[0]] = i
		}
	}
	quoted := map[string]bool{}
	for _, line := range strings.Split(amendments, "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		if !strings.HasPrefix(line, "| K-") {
			if strings.HasSuffix(strings.TrimSpace(line), "| folded |") {
				if id, err := strconv.Atoi(rowCells(line)[0]); err == nil {
					folded[id] = true
				}
			}
			continue
		}
		row := rowCells(line)[0]
		entry, ok := amendedRowEntries[row]
		if !ok {
			return nil, fmt.Errorf("an amendment to %s has no entry number in the register's reader", row)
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
			return nil, fmt.Errorf("entry %d changes %s without quoting its current row", entry, row)
		}
	}
	for _, row := range slices.Sorted(maps.Keys(amendedRowEntries)) {
		if _, ok := index[row]; !ok {
			return nil, fmt.Errorf("neither Appendix K nor its amendments supply %s", row)
		}
	}
	return lines, nil
}

// Rows answers Appendix K's rows from DESIGN-COMPUTE.md with DESIGN-SECOND-PASS.md's decided amendments applied, in
// the design's order, refusing a row that does not read.
func Rows(design []byte, amendments []byte) ([]*Row, error) {
	start := bytes.Index(design, []byte("\n## Appendix K. The waits register\n"))
	if start < 0 {
		return nil, errors.New("DESIGN-COMPUTE.md has no Appendix K")
	}
	appendix := design[start+1:]
	if end := bytes.Index(appendix[1:], []byte("\n## ")); 0 <= end {
		appendix = appendix[:end+1]
	}
	lines, err := amendedLines(string(appendix), string(amendments))
	if err != nil {
		return nil, err
	}
	rows := []*Row{}
	seen := map[string]bool{}
	for _, line := range lines {
		if !strings.HasPrefix(line, "| K-") {
			continue
		}
		cells := rowCells(line)
		if len(cells) != 9 {
			return nil, fmt.Errorf("Appendix K's row %q has %d cells, not 9", cells[0], len(cells))
		}
		if seen[cells[0]] || !rowIdPattern.MatchString(cells[0]) {
			return nil, fmt.Errorf("Appendix K's row %q is repeated or not named K-n", cells[0])
		}
		seen[cells[0]] = true
		row := &Row{Id: cells[0], Wait: cells[1], Holds: cells[3], Deadline: cells[5], Default: cells[6], Cause: cells[7]}
		if row.Default == "—" {
			row.Default = ""
		}
		if row.Cause != CauseOutside && !slices.Contains(Causes, row.Cause) {
			return nil, fmt.Errorf("Appendix K's %s has the cause %q, which §34.5 does not name", row.Id, row.Cause)
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, errors.New("Appendix K has no rows")
	}
	return rows, nil
}

// NoDeadline answers whether the row's deadline is "none", in any of the forms that say why.
func (self *Row) NoDeadline() bool {
	return strings.HasPrefix(self.Deadline, "none")
}

// A deadline cell that is another event's end and not a time: a response's end, a local fsync, a free slot. No clock
// predicts one, so a wait of its row may carry no time.
var eventDeadlinePattern = regexp.MustCompile(`\bend\b|\bfsync\b|\bown limits\b|^room on |'s call$|^a direct call's `)

// EventDeadline answers whether the row's deadline is another event's end.
func (self *Row) EventDeadline() bool {
	return !self.NoDeadline() && eventDeadlinePattern.MatchString(self.Deadline)
}

// What a row's holds cell calls the four things a wait can hold (§34.5).
var heldWords = map[string]string{
	"call": "call", "calls": "call", "retry": "call", "job": "call", "action": "call", "request": "call", "command": "call",
	"agent": "agent", "agents": "agent", "parent": "agent", "child": "agent",
	"delivery": "agent", "run": "run", "runs": "run", "session": "session", "save": "session",
}

// The words of a holds cell.
var heldWordPattern = regexp.MustCompile(`[a-z]+`)

// Allows answers whether the row's holds cell names what a wait holds: call, agent, run or session. A row that holds
// nothing still names the call it runs in, the least a wait can.
func (self *Row) Allows(holds string) bool {
	if holds == "call" && strings.HasPrefix(self.Holds, "nothing") {
		return true
	}
	for _, word := range heldWordPattern.FindAllString(self.Holds, -1) {
		if heldWords[word] == holds {
			return true
		}
	}
	return false
}

// RowFindings names each row that has no deadline and does not say why (R-PAR-6).
func RowFindings(rows []*Row) []string {
	findings := []string{}
	for _, row := range rows {
		if row.Deadline == "" || row.Deadline == "—" {
			findings = append(findings, fmt.Sprintf("Appendix K's %s names no deadline", row.Id))
			continue
		}
		reason := row.Deadline
		if !row.NoDeadline() {
			continue
		}
		said := false
		for _, form := range []string{"none: ", "none by default: ", "none where "} {
			if after, ok := strings.CutPrefix(reason, form); ok && strings.TrimSpace(after) != "" {
				said = true
			}
		}
		if !said {
			findings = append(findings, fmt.Sprintf("Appendix K's %s has no deadline and does not say why: %q", row.Id, row.Deadline))
		}
	}
	return findings
}

// Call is one HarnessWait the code builds, its fields as written: empty where the code computes one as it runs, which
// Harness.Wait checks against the register then.
type Call struct {
	// file:line
	At      string
	Row     string
	Cause   string
	Holds   string
	Default string
	// whether the literal sets a deadline
	HasDeadline bool
	// the fields a wait may not leave out that the literal leaves out
	Missing []string
}

// Code is what a set of sources waits on.
type Code struct {
	// Every HarnessWait literal that names a cause or a row, in file order.
	Calls []*Call
	// Every "K-n" string literal by row, with where it stands: a row picked as the code runs is named by one.
	RowPlaces map[string][]string
	// Those only compared with, in an == or != or a switch's case: they ask which wait this is and make none, so they
	// keep no row from being stale.
	RowTests map[string][]string
}

// ReadCode reads the waits of the root package's sources, by file name. The register itself and the helper, which name
// rows without waiting on one, and test files are left out.
func ReadCode(sources map[string][]byte) (*Code, error) {
	code := &Code{RowPlaces: map[string][]string{}, RowTests: map[string][]string{}}
	for _, path := range slices.Sorted(maps.Keys(sources)) {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			path == "harness_wait_register.go" || path == "harness_wait.go" || !bytes.Contains(sources[path], []byte(`"K-`)) {
			continue
		}
		fileSet := token.NewFileSet()
		syntax, err := parser.ParseFile(fileSet, path, sources[path], parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		tests := map[ast.Expr]bool{}
		ast.Inspect(syntax, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.BinaryExpr:
				if typed.Op == token.EQL || typed.Op == token.NEQ {
					tests[typed.X], tests[typed.Y] = true, true
				}
			case *ast.CaseClause:
				for _, value := range typed.List {
					tests[value] = true
				}
			case *ast.BasicLit:
				if row := rowLiteral(typed); row != "" {
					places := code.RowPlaces
					if tests[typed] {
						places = code.RowTests
					}
					places[row] = append(places[row], fileSet.Position(typed.Pos()).String())
				}
			case *ast.CompositeLit:
				if name, ok := typed.Type.(*ast.Ident); ok && name.Name == "HarnessWait" {
					position := fileSet.Position(typed.Pos())
					code.Calls = append(code.Calls, readCall(fmt.Sprintf("%s:%d", position.Filename, position.Line), typed))
				}
			}
			return true
		})
	}
	return code, nil
}

// The row a string literal names, "" for any other literal.
func rowLiteral(expression ast.Expr) string {
	literal, ok := expression.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return ""
	}
	value, err := strconv.Unquote(literal.Value)
	if err != nil || !rowIdPattern.MatchString(value) {
		return ""
	}
	return value
}

// One wait literal's fields.
func readCall(at string, literal *ast.CompositeLit) *Call {
	call := &Call{At: at}
	named := map[string]bool{}
	for _, element := range literal.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			call.Missing = append(call.Missing, "field names")
			continue
		}
		key, _ := field.Key.(*ast.Ident)
		if key == nil {
			continue
		}
		named[key.Name] = true
		constant := ""
		if name, ok := field.Value.(*ast.Ident); ok {
			constant = name.Name
		}
		switch key.Name {
		case "Row":
			call.Row = rowLiteral(field.Value)
		case "Cause":
			if cause := strings.ToLower(strings.TrimPrefix(constant, "HarnessWait")); slices.Contains(Causes, cause) {
				call.Cause = cause
			}
		case "Holds":
			if holds, ok := strings.CutPrefix(constant, "HarnessWaitHolds"); ok {
				call.Holds = strings.ToLower(holds)
			}
		case "Deadline":
			call.HasDeadline = true
		case "Default":
			if literal, ok := field.Value.(*ast.BasicLit); ok {
				call.Default, _ = strconv.Unquote(literal.Value)
			}
		}
	}
	// A literal with no row is a host's work whose wait takes its row where it queues; the one that waits names all.
	if named["Row"] {
		for _, field := range []string{"Cause", "Holds", "On"} {
			if !named[field] {
				call.Missing = append(call.Missing, field)
			}
		}
	}
	return call
}

// CallFindings holds every wait the code builds to its row's cause, what it holds, its deadline and its default, and
// every row the code names to the register, naming the row and the call.
func CallFindings(rows []*Row, code *Code) []string {
	idRows := map[string]*Row{}
	for _, row := range rows {
		idRows[row.Id] = row
	}
	findings := []string{}
	for _, call := range code.Calls {
		if len(call.Missing) > 0 {
			findings = append(findings, fmt.Sprintf("%s: a wait must name Cause, Holds and On; it leaves out %s", call.At, strings.Join(call.Missing, ", ")))
		}
		if call.Row == "" {
			continue
		}
		row := idRows[call.Row]
		if row == nil || row.Cause == CauseOutside {
			// named below, with every other place that names it
			continue
		}
		if call.Cause != "" && call.Cause != row.Cause {
			findings = append(findings, fmt.Sprintf("%s: %s has cause %s, want %s", call.At, call.Row, call.Cause, row.Cause))
		}
		if call.Holds != "" && !row.Allows(call.Holds) {
			findings = append(findings, fmt.Sprintf("%s: %s cannot hold %s: it holds %s", call.At, call.Row, call.Holds, row.Holds))
		}
		if !call.HasDeadline && !row.NoDeadline() && !row.EventDeadline() {
			findings = append(findings, fmt.Sprintf("%s: %s needs a deadline: %s", call.At, call.Row, row.Deadline))
		}
		if call.Default != "" && call.Default != row.Default {
			findings = append(findings, fmt.Sprintf("%s: %s has default %q, want %q", call.At, call.Row, call.Default, row.Default))
		}
	}
	for _, places := range []map[string][]string{code.RowPlaces, code.RowTests} {
		for _, id := range slices.Sorted(maps.Keys(places)) {
			if row := idRows[id]; row == nil || row.Cause == CauseOutside {
				findings = append(findings, fmt.Sprintf("%s: %s is no row of a run's work in Appendix K", strings.Join(places[id], ", "), id))
			}
		}
	}
	return findings
}

// StaleFindings names each row of a run's work whose wait the code does not make and awaiting does not list, and each
// row awaiting lists that the code names or the register lacks.
func StaleFindings(rows []*Row, code *Code, awaiting map[string]string) []string {
	findings := []string{}
	registered := map[string]bool{}
	for _, row := range rows {
		if row.Cause == CauseOutside {
			continue
		}
		registered[row.Id] = true
		_, listed := awaiting[row.Id]
		places := code.RowPlaces[row.Id]
		switch {
		case len(places) == 0 && !listed:
			findings = append(findings, fmt.Sprintf("Appendix K's %s is stale: no wait of the code names it (%s)", row.Id, row.Wait))
		case len(places) > 0 && listed:
			findings = append(findings, fmt.Sprintf("%s is named by the code (%s) and still listed as awaiting it", row.Id, places[0]))
		}
	}
	for _, id := range slices.Sorted(maps.Keys(awaiting)) {
		if !registered[id] {
			findings = append(findings, fmt.Sprintf("the awaiting list names %s, which is no row of a run's work in Appendix K", id))
		}
	}
	return findings
}
