//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The timings, which no two runs share.
var testRgTiming = regexp.MustCompile(`"(nanos|secs)":[0-9]+|"(human)":"[0-9.]+s"|(?m)^[0-9.]+ seconds`)

// Replaces each timing the way the recording did.
func testRgUntimed(text string) string {
	return testRgTiming.ReplaceAllStringFunc(text, func(timing string) string {
		name, _, _ := strings.Cut(timing, ":")
		switch {
		case name == `"human"`:
			return `"human":"0s"`
		case strings.HasSuffix(name, " seconds"):
			return "0 seconds"
		}
		return name + ":0"
	})
}

// Compares ur rg with a recording under testdata/rg, byte for byte apart from timings: what ripgrep 15.2.0 printed over the
// same files under a folder whose name is as long as the repo's, each search under a line with its status and arguments.
func testRgRecording(t *testing.T, name string, count int, files map[string]string) {
	t.Helper()
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for name, text := range files {
		world.write(t, name, text, false)
	}
	recorded, err := os.ReadFile(filepath.Join("testdata", "rg", name))
	if err != nil {
		t.Fatal(err)
	}
	searches := strings.Split("\n"+string(recorded), "\n$ ")[1:]
	if len(searches) != count {
		t.Fatalf("the recording holds %d searches", len(searches))
	}
	for index, search := range searches {
		heading, want, _ := strings.Cut(search, "\n")
		if index+1 < len(searches) && want != "" {
			want += "\n"
		}
		statusText, argumentText, _ := strings.Cut(heading, " ")
		status, err := strconv.Atoi(statusText)
		if err != nil {
			t.Fatal(err)
		}
		var argv []string
		if err := json.Unmarshal([]byte(argumentText), &argv); err != nil {
			t.Fatal(err)
		}
		out, err := world.access(false).Search(t.Context(), &RgArgs{Args: argv})
		if err != nil {
			t.Errorf("rg %q: %v", argv, err)
			continue
		}
		if text := testRgUntimed(out.Text); out.ExitCode != status || text != want {
			t.Errorf("rg %q ended with status %d and printed\n%s\nwanted status %d and\n%s", argv, out.ExitCode, text, status, want)
		}
	}
}

// What a search selects, prints and counts where it ends before its file does: at the limit of -m with and without
// context, at --stop-on-nonmatch, and at a NUL; and what --stats and --json then count as searched. ripgrep counts as far
// as it had come in its line buffer, so the numbers differ with the flags. A line that begins with no line end before it,
// as one of --null-data does, has no match of ^ to show unless the buffer begins with it.
func TestRgEvsStopsAsRipgrep(t *testing.T) {
	testRgRecording(t, "stops.txt", 38, map[string]string{
		"late.dat":  strings.Repeat("zz\n", 30000) + "foo\nzz\n" + strings.Repeat("zz\n", 30000) + "\x00\nfoo\n",
		"lines.txt": "fn\nfoo\nfn\nfoo tail\nmid\nfn foo\nfn\nfoo",
		"long.txt":  strings.Repeat("zz\n", 40000) + "foo\nzz\nfoo\n" + strings.Repeat("zz\n", 40000),
		"mid.dat":   "aa\nbb\ncc\nfoo\ndd\nee\n\x00ff\nfoo\ngg\n",
		"nul.dat":   "fn\nfoo\n\x00z\nfn\nfoo\n",
		"plain.txt": "aa\nfoo\nbb\ncc\nfoo\nfoo\ndd\nab foo\nfoo",
		"rows.txt":  "foo\nab\x00x\nfoo\x00foo\x00ab foo\nfoo\n",
	})
}

// What a pattern outside the grammar is refused with, in ripgrep's words and with its marks under the pattern, and which of
// the strange ones it takes. The four that ripgrep answers with a hint at PCRE2, which ur rg has not, are left out.
func TestRgEvsRefusesPatternsAsRipgrep(t *testing.T) {
	testRgRecording(t, "patterns.txt", 89, map[string]string{"t.txt": "foo a2 z - ] [ \\ k K a.b\naab\n"})
}
