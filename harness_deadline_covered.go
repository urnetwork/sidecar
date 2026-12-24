//go:build !ios_extension && !sidecar_http

// The evidence that a refactor is low-risk (DESIGN-COMPUTE §35.7). A later item
// may change the first pass's own code only where the checks exercise it, so
// the Harness runs them once more on the code before and after, recording the
// lines they run. A line they never reach makes the change an offer, and so does
// a declaration outside any function: loading it is no use of it. Go's and
// Python's own tools report lines. Under any other test command there is no
// evidence, and the change is offered.
package sidecar

import (
	"context"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Test commands whose runner reports lines. The arguments are plain words, so
// the command can be written again with the runner's own flags beside them.
var (
	harnessGoTest     = regexp.MustCompile(`^go test((?: [A-Za-z0-9_./=-]+)*)$`)
	harnessPythonTest = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:python3? -m )?(unittest|pytest)((?: [A-Za-z0-9_./=-]+)*)$`)
	})
)

// Go's prints the module it names files under, then its profile. Python's prints what each line of the named files did, 1
// where the tests ran it. Its trace counts what runs as a module loads, so a line outside any function is left out, and
// a function's head counts as run where its body did. Lines that do nothing by themselves are listed as run: blank ones,
// comments, closing brackets, and a keyword alone whose block is counted on its own lines. Text inside a string is none
// of these, whatever it looks like. The script is read apart from the repository, whose modules could stand in for
// Python's own.
const (
	harnessGoLines = `lines=$(mktemp -d)
trap 'rm -rf -- "$lines"' EXIT
go test -count=1 -coverpkg=./... -coverprofile="$lines/profile"%s >/dev/null
sed -n 's/^module //p' go.mod | head -n 1
sed 1d "$lines/profile"`
	harnessPythonLines = `lines=$(mktemp -d)
trap 'rm -rf -- "$lines"' EXIT
python3 -m trace --count --missing --coverdir "$lines" --ignore-dir "$(python3 -c 'import sys; print(sys.base_prefix)')" --module %s%s >/dev/null
python3 -I - "$lines" %s <<'END'
import ast, io, pathlib, sys, tokenize

quiet = {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER}
for name in sys.argv[2:]:
    listing = pathlib.Path(sys.argv[1], name[:-3].replace("/", ".") + ".cover")
    if not name.endswith(".py") or not listing.is_file():
        continue
    # each line of the listing opens with its count, a mark that it never ran, or seven spaces
    ran = {}
    with listing.open(errors="replace") as file:
        for number, line in enumerate(file, 1):
            if line[:7].strip():
                ran[number] = line[:7] != ">>>>>> "
    with tokenize.open(name) as file:
        text = file.read()
    words = {}
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type in quiet or token.type == tokenize.OP and token.string in ")]},:":
            continue
        for number in range(token.start[0], token.end[0] + 1):
            words.setdefault(number, []).append(token.string)
    # an outer function comes before those inside it, whose own heads then answer for them
    held = {}
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0].lineno
            body = {number: ran[number] for number in range(first, node.end_lineno + 1) if number in ran}
            for number in range(node.lineno, node.end_lineno + 1):
                held.pop(number, None)
            if node.lineno < first:
                held.update(body)
                held.update((number, any(body.values())) for number in range(node.lineno, first))
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and node.lineno in ran:
            held.update((number, ran[node.lineno]) for number in range(node.lineno, node.end_lineno + 1))
    for number in range(1, text.count("\n") + 2):
        if number not in words or words[number] in (["else"], ["finally"], ["try"]):
            held[number] = True
    print("file", name)
    for number, state in held.items():
        print(number, int(state))
END`
)

// Whether the checks run each line of code in a file, by path and then line. A
// line they give no evidence of is absent, such as a declaration outside any
// function, whose effect the runner can't tell.
type harnessLinesRun map[string]map[int]bool

// A comment for a reader. Go and its tools take instructions from the others.
var harnessGoRemark = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?s)^(?://(?:[ \t]+[^+\s].*)?|/\*.*)$`)
})

// The lines of a Go file that do nothing by themselves: blank, a comment, closing brackets, or an import, which the build
// itself checks. An import made for its side effects does more than name a package, and beside C's a comment is code.
func harnessGoIdleLines(source string) (map[int]bool, error) {
	files := token.NewFileSet()
	parsed, err := parser.ParseFile(files, "", source, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	c := slices.ContainsFunc(parsed.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"C"` })
	idle := map[int]bool{}
	for line := range strings.Count(source, "\n") + 1 {
		idle[line+1] = true
	}
	file := files.AddFile("", -1, len(source))
	var words scanner.Scanner
	words.Init(file, []byte(source), nil, scanner.ScanComments)
	for {
		at, kind, text := words.Scan()
		switch kind {
		case token.EOF:
			for _, declaration := range parsed.Decls {
				if group, ok := declaration.(*ast.GenDecl); ok && group.Lparen.IsValid() {
					idle[files.PositionFor(group.Pos(), false).Line] = true
				}
			}
			for _, spec := range parsed.Imports {
				idle[files.PositionFor(spec.Pos(), false).Line] = spec.Path.Value != `"C"` && (spec.Name == nil || spec.Name.Name != "_")
			}
			return idle, nil
		case token.RPAREN, token.RBRACK, token.RBRACE, token.COMMA, token.SEMICOLON:
			continue
		case token.COMMENT:
			if !c && harnessGoRemark().MatchString(text) {
				continue
			}
		}
		first := files.PositionFor(at, false).Line
		for line := first; line <= first+strings.Count(text, "\n"); line++ {
			delete(idle, line)
		}
	}
}

// Read Go's cover profile: a block's last column on a line still counts that line.
func harnessGoLinesRun(output string) harnessLinesRun {
	module, profile, _ := strings.Cut(output, "\n")
	run := harnessLinesRun{}
	block := regexp.MustCompile(`^(.+):([0-9]+)\.[0-9]+,([0-9]+)\.[0-9]+ [0-9]+ ([0-9]+)$`)
	for line := range strings.Lines(profile) {
		match := block.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		name, ok := strings.CutPrefix(match[1], module+"/")
		if !ok {
			continue
		}
		if run[name] == nil {
			run[name] = map[int]bool{}
		}
		first, _ := strconv.Atoi(match[2])
		last, _ := strconv.Atoi(match[3])
		for number := first; number <= last; number++ {
			run[name][number] = run[name][number] || match[4] != "0"
		}
	}
	return run
}

// Read what Python's lines did, under the name of their file.
func harnessPythonLinesRun(output string) harnessLinesRun {
	run := harnessLinesRun{}
	name := ""
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if held, ok := strings.CutPrefix(line, "file "); ok {
			name = held
			run[name] = map[int]bool{}
			continue
		}
		number, state, ok := strings.Cut(line, " ")
		if at, err := strconv.Atoi(number); ok && err == nil && name != "" {
			run[name][at] = state == "1"
		}
	}
	return run
}

// Run the configured test on a plain copy of the tree and read which lines of the named files it ran.
func (self *harnessAgent) checkoutLinesRun(ctx context.Context, tree string, names []string) (harnessLinesRun, error) {
	test := self.spec.Test
	if test == "" {
		test = self.repositoryTest
	}
	var command string
	read := harnessPythonLinesRun
	goTest := harnessGoTest.FindStringSubmatch(test)
	if goTest != nil {
		command, read = fmt.Sprintf(harnessGoLines, goTest[1]), harnessGoLinesRun
	} else if match := harnessPythonTest().FindStringSubmatch(test); match != nil {
		command = fmt.Sprintf(harnessPythonLines, match[1], match[2], strings.Join(names, " "))
	} else {
		return nil, errHarnessCheckout
	}
	id := NewId()
	directory := "/tmp/ur-later-" + hex.EncodeToString(id[:])
	defer self.removeCheckoutCopy(ctx, directory)
	if _, err := self.checkoutCommand(ctx, "mkdir -m 700 -- "+directory+`
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GIT_INDEX_FILE="$tmp/index"
g read-tree `+tree+`
g checkout-index -a -f --prefix=`+directory+`/`); err != nil {
		return nil, err
	}
	var output *harnessBashResult
	err := self.inCheckoutCopy(directory, func() error {
		var err error
		output, err = self.enclaveCheck(ctx, "set -euo pipefail\n"+command, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	if output.TimedOut || output.StdoutTruncated || output.ExitCode == nil || *output.ExitCode != 0 {
		return nil, errHarnessCheckout
	}
	run := read(output.Stdout)
	if goTest == nil {
		return run, nil
	}
	for _, name := range names {
		if run[name] == nil {
			continue
		}
		source, err := self.checkoutCommand(ctx, "g cat-file blob '"+tree+":"+name+"'")
		if err != nil {
			return nil, err
		}
		idle, err := harnessGoIdleLines(source)
		if err != nil {
			return nil, err
		}
		for line := range idle {
			if _, code := run[name][line]; !code {
				run[name][line] = idle[line]
			}
		}
	}
	return run, nil
}

// Point the commands at a copy the Harness made, for one check.
func (self *harnessAgent) inCheckoutCopy(directory string, check func() error) error {
	self.stateLock.Lock()
	candidate := self.enclaveDir
	self.enclaveDir = directory
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		self.enclaveDir = candidate
		self.stateLock.Unlock()
	}()
	return check()
}

// Remove a copy, whatever ended its check.
func (self *harnessAgent) removeCheckoutCopy(ctx context.Context, directory string) {
	if _, err := self.checkoutCommand(context.WithoutCancel(ctx), "rm -rf -- "+directory); err != nil {
		self.harness.log.Warningf("[harness]could not remove a checkout's copy")
	}
}

// Whether the candidate only rewrites existing files of its own slice, on lines
// the checks run both before and after. What a refactor removes counts too.
func (self *harnessAgent) checkoutCovered(ctx context.Context) bool {
	c := self.delivery.checkout
	output, err := self.checkoutCommand(ctx, "g diff --no-ext-diff --no-renames --raw --abbrev=40 "+c.parent+" "+c.verified+" --")
	if err != nil {
		return false
	}
	names := []string{}
	for line := range strings.Lines(output) {
		place, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		fields := strings.Fields(strings.TrimPrefix(place, ":"))
		if !ok || len(fields) != 5 || fields[4] != "M" || fields[0] != fields[1] || fields[0] != "100644" && fields[0] != "100755" ||
			!harnessCheckoutPath.MatchString(name) || harnessProtectedTest(name) || !slices.Contains(self.delivery.laterStep.Makes, name) {
			return false
		}
		names = append(names, name)
	}
	hunks, err := self.checkoutHunks(ctx, c.parent, c.verified)
	if err != nil || len(hunks) == 0 {
		return false
	}
	before, err := self.checkoutLinesRun(ctx, c.parent, names)
	if err != nil {
		return false
	}
	after, err := self.checkoutLinesRun(ctx, c.verified, names)
	if err != nil {
		return false
	}
	// a line with no answer is no evidence
	reached := func(run harnessLinesRun, path string, start, count int) bool {
		for number := start; number < start+count; number++ {
			if !run[path][number] {
				return false
			}
		}
		return len(run[path]) != 0
	}
	files := map[string]bool{}
	for _, hunk := range hunks {
		files[hunk.path] = true
		if !reached(before, hunk.path, hunk.oldStart, hunk.oldCount) || !reached(after, hunk.path, hunk.newStart, hunk.newCount) {
			return false
		}
	}
	return len(files) == len(names)
}
