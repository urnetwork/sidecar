//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The rest of §32.4's flags over one small ref: each search's output and status are ripgrep's own over the same files.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const testRgFlagRoot = "ur://example/repo"

// A ref of a few files and links, which tells each one's size and times.
type testRgFlagRef struct {
	id    Id
	files map[string]string
	links map[string]string
	// The files the ignore files leave out, as the names index says.
	ignored []string
	// Files written after the first, by minutes.
	written map[string]int64
	created map[string]int64
	reads   []string
}

// That ref with files whose names, sizes and texts tell the flags apart.
func newTestRgFlagRef() *testRgFlagRef {
	return &testRgFlagRef{
		id: NewId(),
		files: map[string]string{
			".gitignore": "*.tmp\n", ".ignore": "*.log\n", ".ignored": "docs/\n*.dat\n", ".nopats": "", ".pats": "deep\nfoo four\r\n",
			"a.txt": "a\tb foo bar\n  foo foo\nzzz\n", "b.txt": "foo\r\nbar foo\r\n", "bin.dat": "foo\x00bar\nfoo2\n",
			"docs/.ignore": "*.lst\n", "docs/c.txt": "foo deep\n", "docs/deeper/d.md": "one\nfoo one\ntwo\nthree\nfoo four\nfive\n",
			"docs/e.lst": "foo list\n", "latin.txt": "caf\xe9 foo\n", "none.txt": "one\ntwo\n", "skip.log": "foo log\n", "x.tmp": "foo tmp\n",
		},
		links:   map[string]string{"l.txt": "a.txt", "ld": "docs/deeper"},
		ignored: []string{"skip.log", "docs/e.lst"},
	}
}

// A file's text, or a link's target.
func (self *testRgFlagRef) content(name string) (string, bool) {
	if target, ok := self.links[name]; ok {
		return target, true
	}
	content, ok := self.files[name]
	return content, ok
}

// The names of the files and links, sorted.
func (self *testRgFlagRef) names() []string {
	return slices.Sorted(slices.Values(slices.Concat(slices.Collect(maps.Keys(self.files)), slices.Collect(maps.Keys(self.links)))))
}

// The entries right below the path.
func (self *testRgFlagRef) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	listing := &EvsListing{RefId: self.id, HeadVersion: 4}
	seen := map[string]bool{}
	for _, name := range self.names() {
		if args.Path != "" {
			rest, ok := strings.CutPrefix(name, args.Path+"/")
			if !ok {
				continue
			}
			name = rest
		}
		base, _, isDirectory := strings.Cut(name, "/")
		if seen[base] {
			continue
		}
		seen[base] = true
		kind := protocol.EvsEntryKind_EVS_ENTRY_FILE
		if isDirectory {
			kind = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		}
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(base), Kind: kind})
	}
	return listing, nil
}

// The file's head, the read noted; refused past the bound.
func (self *testRgFlagRef) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	content, ok := self.content(args.Path)
	if !ok {
		return nil, fmt.Errorf("%s is not in the ref", args.Path)
	}
	self.reads = append(self.reads, args.Path)
	if args.MaxByteCount < int64(len(content)) {
		return nil, ErrEvsReadTooLarge
	}
	if _, err := io.WriteString(out, content); err != nil {
		return nil, err
	}
	info := &EvsFileInfo{RefId: self.id, HeadVersion: 4, Version: 1, Mode: 0o100644, Provenance: &EvsPushProvenance{}}
	if _, ok := self.links[args.Path]; ok {
		info.Mode = EvsGitModeSymlink
	}
	return info, nil
}

// Visits every name, the ignored ones marked.
func (self *testRgFlagRef) RgFileNames(ctx context.Context, ref []byte, git bool, visit func(string, string, uint64, bool, bool)) (Id, uint64, string, error) {
	for _, name := range self.names() {
		kind := "file"
		if _, ok := self.links[name]; ok {
			kind = "link"
		}
		visit(name, kind, 1, false, slices.Contains(self.ignored, name))
	}
	return self.id, 4, "", nil
}

// The sizes and times of names, those that are not there left out.
func (self *testRgFlagRef) RgFileVersions(ctx context.Context, ref []byte, refId Id, head uint64, names []string) (map[string]*RgFileVersion, error) {
	versions := map[string]*RgFileVersion{}
	for _, name := range names {
		if content, ok := self.content(name); ok {
			_, link := self.links[name]
			versions[name] = &RgFileVersion{ByteCount: int64(len(content)), Link: link, TimeMs: self.written[name]}
		}
	}
	return versions, nil
}

// The time the test gave the file, 0 for none.
func (self *testRgFlagRef) RgCreatedTimeMs(ctx context.Context, ref []byte, name string) (int64, error) {
	return self.created[name], nil
}

// An access to the one repo, at a fixed time.
func (self *testRgFlagRef) access() *RgAccess {
	return &RgAccess{Now: time.Unix(1000, 0), Repos: []*RgRepo{{
		Reader: self, Remote: EvsRepoRemote{Url: testRgFlagRoot}, Allow: func(ref, name string) bool { return true },
	}}}
}

// Runs one search over the ref, with the files its flags name taken from the ref too.
func (self *testRgFlagRef) search(t *testing.T, args ...string) *RgResult {
	t.Helper()
	argv := []string{}
	for index, word := range args {
		if 0 < index && (args[index-1] == "-f" || args[index-1] == "--ignore-file") {
			word = testRgFlagRoot + "/" + word
		}
		argv = append(argv, word)
	}
	result, err := self.access().Search(t.Context(), &RgArgs{Args: append(argv, testRgFlagRoot)})
	if err != nil {
		t.Fatalf("rg %q: %v", args, err)
	}
	return result
}

var (
	testRgSeconds      = regexp.MustCompile(`(?m)^[0-9.]+ seconds`)
	testRgElapsed      = regexp.MustCompile(`"(elapsed|elapsed_total)":\{[^{}]*\}`)
	testRgPrintedCount = regexp.MustCompile(`(?m)^([0-9]+) bytes printed$`)
	testRgPrintedField = regexp.MustCompile(`"bytes_printed":[0-9]+`)
)

// An output without what differs between two runs: the times, and the count of bytes printed, which the paths change.
func testRgSteady(text string) string {
	text = testRgSeconds.ReplaceAllString(text, "T seconds")
	text = testRgElapsed.ReplaceAllString(text, `"$1":{}`)
	text = testRgPrintedCount.ReplaceAllString(text, "N bytes printed")
	return testRgPrintedField.ReplaceAllString(text, `"bytes_printed":N`)
}

// Each search prints what ripgrep prints over the same files and ends as it does.
func TestRgEvsFlagsPrintAsRipgrep(t *testing.T) {
	ref := newTestRgFlagRef()
	for _, cell := range testRgFlagCells {
		result := ref.search(t, cell.args...)
		root := testRgFlagRoot
		if slices.Contains(cell.args, "--path-separator") {
			root = strings.ReplaceAll(root, "/", "_")
		}
		want := testRgSteady(strings.ReplaceAll(cell.want, "ROOT", root))
		if got := testRgSteady(result.Text); got != want || result.ExitCode != cell.status {
			t.Errorf("rg %q ended with %d and printed\n%q\nwanted %d and\n%q", cell.args, result.ExitCode, got, cell.status, want)
		}
	}
}

// What release 15 of ripgrep changed after the one the cells were recorded from: -v with files that hold no pattern
// selects every line, and --json carries what -r makes of each match.
func TestRgEvsFlagsFollowRelease15(t *testing.T) {
	ref := newTestRgFlagRef()
	result := ref.search(t, "-f", ".nopats", "-v", "-n", "-g", "docs/c.txt", "-g", "none.txt")
	if want := testRgFlagRoot + "/docs/c.txt:1:foo deep\n" + testRgFlagRoot + "/none.txt:1:one\n" + testRgFlagRoot + "/none.txt:2:two\n"; result.ExitCode != 0 || result.Text != want {
		t.Errorf("-v with no pattern ended with %d and printed %q, wanted %q", result.ExitCode, result.Text, want)
	}
	result = ref.search(t, "--json", "-r", "[$0]", "deep", "-g", "docs/c.txt")
	if want := `"submatches":[{"match":{"text":"deep"},"replacement":{"text":"[deep]"},"start":4,"end":8}]`; result.ExitCode != 0 || !strings.Contains(result.Text, want) {
		t.Errorf("--json with -r ended with %d and printed %q, wanted %q in it", result.ExitCode, result.Text, want)
	}
}

// --stats counts the bytes it printed, which is all of the output before the counts.
func TestRgEvsStatsCountWhatIsPrinted(t *testing.T) {
	text := newTestRgFlagRef().search(t, "--stats", "-n", "foo").Text
	lines, _, _ := strings.Cut(text, "\n10 matches\n")
	counted := testRgPrintedCount.FindStringSubmatch(text)
	if counted == nil || counted[1] != strconv.Itoa(len(lines)) {
		t.Fatalf("%d bytes of lines were counted as %q in %q", len(lines), counted, text)
	}
}

// Files go in the order of their versions' times, and with --sortr in the other.
func TestRgEvsSortsByVersionTimes(t *testing.T) {
	ref := newTestRgFlagRef()
	ref.written = map[string]int64{"a.txt": 5, "b.txt": 3, "docs/c.txt": 9, "latin.txt": 1}
	ref.created = map[string]int64{"a.txt": 2, "b.txt": 8, "docs/c.txt": 1, "latin.txt": 4}
	for _, cell := range []struct {
		flag  string
		times map[string]int64
		order int
	}{
		{flag: "--sort=modified", times: ref.written, order: 1}, {flag: "--sortr=modified", times: ref.written, order: -1},
		{flag: "--sort=created", times: ref.created, order: 1}, {flag: "--sortr=created", times: ref.created, order: -1},
	} {
		names := slices.SortedFunc(maps.Keys(cell.times), func(a, b string) int { return cell.order * cmp.Compare(cell.times[a], cell.times[b]) })
		want := ""
		for _, name := range names {
			want += testRgFlagRoot + "/" + name + "\n"
		}
		for _, mode := range []string{"-l", "--files"} {
			args := []string{cell.flag, mode, "-g", "{a,b,c,latin}.txt"}
			if mode == "-l" {
				args = append(args, "foo")
			}
			if got := ref.search(t, args...).Text; got != want {
				t.Errorf("rg %q printed %q, wanted %q", args, got, want)
			}
		}
	}
}

// -L follows a link inside its ref alone: one that leads out, or nowhere, is named and never read past.
func TestRgEvsFollowsLinksInsideTheRef(t *testing.T) {
	ref := newTestRgFlagRef()
	ref.links = map[string]string{
		"docs/deeper/up": "../../a.txt", "docs/twice": "deeper/up", "out": "../other/a.txt", "root": "/etc/hosts", "gone": "nowhere", "turn": "turn",
		"docs/deeper/loop": "..",
	}
	result := ref.search(t, "-L", "-l", "foo bar")
	want := []string{"a.txt", "docs/deeper/up", "docs/twice"}
	listed := []string{}
	for line := range strings.Lines(result.Text) {
		if name, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), testRgFlagRoot+"/"); ok {
			listed = append(listed, name)
		}
	}
	if !slices.Equal(listed, want) || result.ExitCode != 2 {
		t.Fatalf("through links rg listed %q and ended with %d: %q", listed, result.ExitCode, result.Text)
	}
	for _, name := range []string{"out", "root", "gone", "turn"} {
		if !strings.Contains(result.Text, "rg: "+testRgFlagRoot+"/"+name+": ") {
			t.Errorf("nothing was said of the link %s: %q", name, result.Text)
		}
	}
	if slices.ContainsFunc(ref.reads, func(name string) bool { return strings.HasPrefix(name, "..") || path.IsAbs(name) }) {
		t.Fatalf("a link led a read out of the ref: %q", ref.reads)
	}
	if text := ref.search(t, "-l", "foo bar").Text; text != testRgFlagRoot+"/a.txt\n" {
		t.Fatalf("without -L rg listed %q", text)
	}
}

// A value these flags cannot take is refused in ripgrep's words, and a missing file is named.
func TestRgEvsFlagValuesAreRefusedAsRipgrepDoes(t *testing.T) {
	ref := newTestRgFlagRef()
	for _, cell := range []struct {
		args []string
		want string
	}{
		{args: []string{"-E", "nope", "foo"}, want: "rg: error parsing flag -E: grep config error: unknown encoding: nope\n"},
		{args: []string{"-d", "x", "foo"}, want: "rg: error parsing flag -d: value is not a valid number: invalid digit found in string\n"},
		{args: []string{"-M", "x", "foo"}, want: "rg: error parsing flag -M: value is not a valid number: invalid digit found in string\n"},
		{args: []string{"--sort", "nope", "foo"}, want: "rg: error parsing flag --sort: choice 'nope' is unrecognized\n"},
		{args: []string{"-uuuu", "foo"}, want: "rg: error parsing flag -u: flag can only be repeated up to 3 times\n"},
		{args: []string{"--type-add", "bad", "foo"}, want: "rg: invalid definition (format is type:glob, e.g., html:*.html)\n"},
		{args: []string{"--max-filesize", "1Q", "foo"}, want: "rg: error parsing flag --max-filesize: invalid size: invalid format for size '1Q', which should be a non-empty sequence of digits followed by an optional 'K', 'M' or 'G' suffix\n"},
		{args: []string{"-f", "nofile", "foo"}, want: "rg: " + testRgFlagRoot + "/nofile: No such file or directory (os error 2)\n"},
	} {
		result := ref.search(t, cell.args...)
		if result.ExitCode != 2 || result.Text != cell.want {
			t.Errorf("rg %q ended with %d and said %q, wanted %q", cell.args, result.ExitCode, result.Text, cell.want)
		}
	}
	// a missing --ignore-file leaves the search as it is, and its status failed
	result := ref.search(t, "--ignore-file", "nofile", "-l", "deep")
	if want := testRgFlagRoot + "/docs/c.txt\nrg: " + testRgFlagRoot + "/nofile: No such file or directory (os error 2)\n"; result.ExitCode != 2 || result.Text != want {
		t.Errorf("without its ignore file rg ended with %d and printed %q, wanted %q", result.ExitCode, result.Text, want)
	}
	// 100 patterns are the most the files of -f may hold (§32.4)
	ref.files[".pats"] = strings.Repeat("deep\n", 100)
	if result := ref.search(t, "-f", ".pats", "-l"); result.Text != testRgFlagRoot+"/docs/c.txt\n" {
		t.Errorf("with 100 patterns rg printed %q", result.Text)
	}
	ref.files[".pats"] += "deep\n"
	if result := ref.search(t, "-f", ".pats", "-l"); result.ExitCode != 2 || !strings.Contains(result.Text, "more than 100 patterns") {
		t.Errorf("with 101 patterns rg ended with %d and printed %q", result.ExitCode, result.Text)
	}
}

// A line that holds a value the person hid is never taken apart, whatever prints it in parts: it shows whole with its
// marker, and names no match.
func TestRgEvsPartsOfALineKeepHiddenValuesHidden(t *testing.T) {
	const hidden = `hunter2-"orchard`
	ref := newTestRgFlagRef()
	ref.files = map[string]string{"key.txt": "key " + hidden + " end\nnext line\n"}
	access := ref.access()
	list := newTestRedactionList(t, nil, 99)
	access.Redactor = newTestRedactor(t)
	access.Redactor.SetList(list, func() bool { return true })
	if _, err := list.Redact([]byte(hidden)); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{
		{"-r", "$2 $1", `(hunter2)-"(orchard)`},
		{"-M", "12", "--max-columns-preview", "key"},
		{"-M", "12", "--max-columns-preview", "-r", "x", "-C1", "next"},
		{"-M", "12", "--max-columns-preview", "-r", "x", "-v", "next"},
		{"-o", ".{5}"},
		{"-o", `key \S{8}`},
		{"-o", "--column", ".{5}"},
		{"-o", "--trim", "-b", ".{5}"},
		{"-o", "--heading", "--stats", ".{5}"},
		{"-o", "--null-data", ".{5}"},
		{"-o", "-U", `.{5}\S`},
		{"-o", "-v", "-C1", ".{4}unte"},
		{"--json", ".{5}"},
		{"--json", "-U", `.{5}\S`},
		{"--json", "-r", "$0", ".{5}"},
		{"--json", "-C1", "next"},
	} {
		result, err := access.Search(t.Context(), &RgArgs{Args: append(argv, testRgFlagRoot)})
		if err != nil {
			t.Fatalf("rg %q: %v", argv, err)
		}
		if part := testRgPartOf(result.Text, hidden); part != "" || !strings.Contains(result.Text, "[RED") {
			t.Errorf("rg %q showed %q of a hidden value in %q", argv, part, result.Text)
		}
	}
	// a line with nothing hidden still shows in parts
	if result, err := access.Search(t.Context(), &RgArgs{Args: []string{"-o", "next", testRgFlagRoot}}); err != nil || result.Text != testRgFlagRoot+"/key.txt:next\n" {
		t.Errorf("a line with nothing hidden printed %+v, %v", result, err)
	}
}

// Four bytes of value that text shows in a row, and "" where it shows none.
func testRgPartOf(text string, value string) string {
	for start := range len(value) - 3 {
		if part := value[start : start+4]; strings.Contains(text, part) {
			return part
		}
	}
	return ""
}

// A credential that refuses a whole result refuses it in parts too, though no part of it is one.
func TestRgEvsPartsOfALineAreRefusedAsTheLine(t *testing.T) {
	const credential = "token=blue-harbor-4417"
	ref := newTestRgFlagRef()
	ref.files = map[string]string{"key.txt": "key " + credential + " end\n"}
	reads := func(text []byte) bool { return strings.Contains(string(text), credential) }
	for _, argv := range [][]string{{"key"}, {"-o", ".{5}"}, {"-o", "--column", ".{5}"}, {"-r", "$1 ", "(.{5})"}, {"--json", ".{5}"}} {
		access := ref.access()
		access.Secret = reads
		if result, err := access.Search(t.Context(), &RgArgs{Args: append(argv, testRgFlagRoot)}); result != nil || !errors.Is(err, errHarnessDesignSecret) {
			t.Errorf("rg %q answered %+v, %v", argv, result, err)
		}
		// a token form alone refuses only what the live check left of it
		access = ref.access()
		access.Shown = reads
		if result, err := access.Search(t.Context(), &RgArgs{Args: append(argv, testRgFlagRoot)}); result != nil || !errors.Is(err, errHarnessDesignSecret) {
			t.Errorf("rg %q over a token the check left answered %+v, %v", argv, result, err)
		}
		list := newTestRedactionList(t, nil, 99)
		access.Redactor = newTestRedactor(t)
		access.Redactor.SetList(list, func() bool { return true })
		if _, err := list.Redact([]byte(credential)); err != nil {
			t.Fatal(err)
		}
		if result, err := access.Search(t.Context(), &RgArgs{Args: append(argv, testRgFlagRoot)}); err != nil || !strings.Contains(result.Text, "[REDACTED:") {
			t.Errorf("rg %q over a token with its marker answered %+v, %v", argv, result, err)
		}
	}
}

// A line of many matches is never made whole to find that the output has no room for it: what a search takes stays near
// what it may print. With -o the matches there is room for are printed, and with -M the line that is left out still
// tells how many it had.
func TestRgEvsLongLinesStayNearTheOutputsRoom(t *testing.T) {
	const matchCount = 20000
	ref := newTestRgFlagRef()
	ref.files = map[string]string{"long.txt": strings.Repeat("a", matchCount) + "\n"}
	name := testRgFlagRoot + "/long.txt:"
	replacement := strings.Repeat("b", 4096)
	for _, cell := range []struct {
		argv []string
		// what the output holds before its stop, once a line
		line string
	}{
		{argv: []string{"-r", replacement, "a"}},
		{argv: []string{"-r", strings.Repeat("$0", 4096), "a*"}},
		{argv: []string{"--json", "-r", replacement, "a"}},
		{argv: []string{"--vimgrep", "-r", replacement, "a"}},
		{argv: []string{"-o", "-r", strings.Repeat("$0", 4096), "a*"}},
		{argv: []string{"--vimgrep", "a"}, line: strings.Repeat("a", matchCount)},
		{argv: []string{"-o", "-r", replacement, "a"}, line: replacement},
		{argv: []string{"-o", "a"}, line: "a"},
		{argv: []string{"-o", "-U", "a|a\\n"}, line: "a"},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		result := ref.search(t, cell.argv...)
		runtime.ReadMemStats(&after)
		label := cell.argv[0] + " " + cell.argv[len(cell.argv)-1]
		if result.Stop != harnessRgOutputLimit || !strings.Contains(result.Text, harnessRgStopPrefix+harnessRgOutputLimit) {
			t.Errorf("rg %s ended with stop %q", label, result.Stop)
		}
		lines := strings.Count(result.Text, cell.line+"\n")
		if cell.line == "" && strings.Contains(result.Text, name) || cell.line != "" && lines < 2 {
			t.Errorf("rg %s printed %d lines in %d bytes", label, lines, len(result.Text))
		}
		if taken := after.TotalAlloc - before.TotalAlloc; 32*1024*1024 < taken {
			t.Errorf("rg %s took %d bytes for an output of %d", label, taken, len(result.Text))
		}
	}
	result := ref.search(t, "-M", "100", "-r", strings.Repeat("b", 32), "a")
	if want := name + "[Omitted long line with " + strconv.Itoa(matchCount) + " matches]\n"; result.Text != want || result.Stop != "" {
		t.Errorf("a line left out printed %.200q, stop %q, wanted %q", result.Text, result.Stop, want)
	}
}
