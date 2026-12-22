//go:build !ios_extension && !sidecar_http

// The evidence that a refactor is low-risk (DESIGN-COMPUTE §35.7). A later item
// may change the first pass's own code only where the checks exercise it, so
// the Harness runs them once more on the code before and after, recording the
// lines they run. A line they never reach makes the change an offer. Go's and
// Python's own tools report lines. Under any other test command there is no
// evidence, and the change is offered.
package sidecar

import (
	"context"
	"encoding/hex"
	"fmt"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Test commands whose runner reports lines. The arguments are plain words, so
// the command can be written again with the runner's own flags beside them.
var (
	harnessGoTest     = regexp.MustCompile(`^go test((?: [A-Za-z0-9_./=-]+)*)$`)
	harnessPythonTest = regexp.MustCompile(`^(?:python3? -m )?(unittest|pytest)((?: [A-Za-z0-9_./=-]+)*)$`)
)

// Each prints the module it names files under, then what each line did.
const (
	harnessGoLines = `lines=$(mktemp -d)
trap 'rm -rf -- "$lines"' EXIT
go test -count=1 -coverpkg=./... -coverprofile="$lines/profile"%s >/dev/null
sed -n 's/^module //p' go.mod | head -n 1
sed 1d "$lines/profile"`
	harnessPythonLines = `lines=$(mktemp -d)
trap 'rm -rf -- "$lines"' EXIT
python3 -m trace --count --missing --coverdir "$lines" --ignore-dir "$(python3 -c 'import sys; print(sys.base_prefix)')" --module %s%s >/dev/null
cd "$lines"
for name in *.cover; do
    echo "file $name"
    awk '/^ *[0-9]+: /{print NR, 1} /^>>>>>> /{print NR, 0}' "$name"
done`
)

// Whether the checks run each line of code in a file, by path and then line. A
// line that holds no statement of its own is absent, and so is a declaration
// outside any function, whose effect the runner can't tell.
type harnessLinesRun map[string]map[int]bool

// Lines that do nothing by themselves, with their indent trimmed: blank, a comment, a closing bracket, or a Python
// keyword whose block is counted on its own lines. Go reads instructions from some comments, and those are not idle.
var (
	harnessGoIdle     = regexp.MustCompile(`^(?://(?:[ \t]+[^+#\s].*)?|[)\]}]+[,;]?)?$`)
	harnessPythonIdle = regexp.MustCompile(`^(?:#.*|[)\]}]+[,:]?|(?:else|finally|try):(?:\s*#.*)?)?$`)
)

// The lines of a Go file's imports, which the build itself checks. One made for its side effects does more than name a
// package, and C's holds code.
func harnessGoImportLines(source string) map[int]bool {
	lines := map[int]bool{}
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "", source, parser.ImportsOnly)
	if err != nil {
		return lines
	}
	for _, declaration := range file.Decls {
		lines[files.Position(declaration.Pos()).Line] = true
	}
	for _, spec := range file.Imports {
		lines[files.Position(spec.Pos()).Line] = spec.Path.Value != `"C"` && (spec.Name == nil || spec.Name.Name != "_")
	}
	return lines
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

// Read the listing of Python's trace, which names a module's file by its dotted name.
func harnessPythonLinesRun(output string) harnessLinesRun {
	run := harnessLinesRun{}
	name := ""
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if held, ok := strings.CutPrefix(line, "file "); ok {
			name = strings.ReplaceAll(strings.TrimSuffix(held, ".cover"), ".", "/") + ".py"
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

// Run the configured test on a plain copy of the tree and read which lines it ran.
func (self *harnessAgent) checkoutLinesRun(ctx context.Context, tree string) (harnessLinesRun, error) {
	test := self.spec.Test
	if test == "" {
		test = self.repositoryTest
	}
	var command string
	var read func(string) harnessLinesRun
	if match := harnessGoTest.FindStringSubmatch(test); match != nil {
		command, read = fmt.Sprintf(harnessGoLines, match[1]), harnessGoLinesRun
	} else if match := harnessPythonTest.FindStringSubmatch(test); match != nil {
		command, read = fmt.Sprintf(harnessPythonLines, match[1], match[2]), harnessPythonLinesRun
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
	return read(output.Stdout), nil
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
	changed := 0
	for line := range strings.Lines(output) {
		place, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		fields := strings.Fields(strings.TrimPrefix(place, ":"))
		if !ok || len(fields) != 5 || fields[4] != "M" || fields[0] != fields[1] || fields[0] != "100644" && fields[0] != "100755" ||
			!harnessCheckoutPath.MatchString(name) || harnessProtectedTest(name) || !slices.Contains(self.delivery.laterStep.Makes, name) {
			return false
		}
		changed++
	}
	hunks, err := self.checkoutHunks(ctx, c.parent, c.verified)
	if err != nil || changed == 0 || len(hunks) == 0 {
		return false
	}
	before, err := self.checkoutLinesRun(ctx, c.parent)
	if err != nil {
		return false
	}
	after, err := self.checkoutLinesRun(ctx, c.verified)
	if err != nil {
		return false
	}
	files := map[string]bool{}
	for _, hunk := range hunks {
		files[hunk.path] = true
		if !self.hunkReached(ctx, before, c.parent, hunk, "-", hunk.oldStart) || !self.hunkReached(ctx, after, c.verified, hunk, "+", hunk.newStart) {
			return false
		}
	}
	return len(files) == changed
}

// Whether the checks run each line of one side of a hunk, which starts at number in tree. A line the runner does not
// report is no evidence, so only one that does nothing by itself passes.
func (self *harnessAgent) hunkReached(ctx context.Context, run harnessLinesRun, tree string, hunk harnessHunk, side string, number int) bool {
	lines := run[hunk.path]
	if len(lines) == 0 {
		return false
	}
	idle, unknown := harnessPythonIdle, map[int]bool{}
	if strings.HasSuffix(hunk.path, ".go") {
		idle = harnessGoIdle
	}
	for _, line := range hunk.lines {
		text, ok := strings.CutPrefix(line, side)
		if !ok {
			continue
		}
		if ran, code := lines[number]; code && !ran {
			return false
		} else if !code && !idle.MatchString(strings.TrimSpace(text)) {
			unknown[number] = true
		}
		number++
	}
	if len(unknown) == 0 {
		return true
	}
	if !strings.HasSuffix(hunk.path, ".go") {
		return false
	}
	source, err := self.checkoutCommand(ctx, "g cat-file blob '"+tree+":"+hunk.path+"'")
	if err != nil {
		return false
	}
	imports := harnessGoImportLines(source)
	for at := range unknown {
		if !imports[at] {
			return false
		}
	}
	return true
}
