//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// ur rg's --json against ripgrep's own bytes (rg_print_json.go).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The files ripgrep searched for testdata/rg/json.txt.
var rgPrintJsonFiles = map[string]string{
	"a.txt":     "foo one\nbar\nfoo foo\nbaz\nqux\nfoo last",
	"bad.txt":   "foo \xff\xfe bad\n",
	"bin.dat":   "foo\nab\x00cd\nfoo\n",
	"bom.txt":   "\xef\xbb\xbffoo bom\nx\n",
	"early.txt": "x\nfoo\nbar\nfoo\n",
	"esc.txt":   "aa \"q\" \\ \t\x01\x7f <&> \u2028 foo\r\nfoo\r\n",
	"lines.txt": "fn\nfoo\nfn\nfoo tail\nmid\nfn foo\nfn\nfoo",
	"none.txt":  "nothing here\n",
	"nul.dat":   "fn\nfoo\n\x00z\nfn\nfoo\n",
	"wide.txt":  "\xff\xfef\x00o\x00o\x00 \x00\xe9\x00\n\x00x\x00\n\x00",
}

// The timings, which no two runs share.
var rgPrintJsonTiming = regexp.MustCompile(`"(nanos|secs)":[0-9]+|"(human)":"[0-9.]+s"`)

// Replaces each timing the way the recording did.
func rgPrintJsonUntimed(text string) string {
	return rgPrintJsonTiming.ReplaceAllStringFunc(text, func(timing string) string {
		name, _, _ := strings.Cut(timing, ":")
		if name == `"human"` {
			return `"human":"0s"`
		}
		return name + ":0"
	})
}

// --json prints ripgrep's own bytes: testdata/rg/json.txt holds what ripgrep 14.1.1 printed over the same files under
// a folder whose name is as long as the repo's, each search under a line with its status and arguments.
func TestRgEvsPrintsRipgrepsJson(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for name, text := range rgPrintJsonFiles {
		world.write(t, name, text, false)
	}
	recorded, err := os.ReadFile("testdata/rg/json.txt")
	if err != nil {
		t.Fatal(err)
	}
	searches := strings.Split("\n"+string(recorded), "\n$ ")[1:]
	if len(searches) != 19 {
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
		if text := rgPrintJsonUntimed(out.Text); out.ExitCode != status || text != want {
			t.Errorf("rg %q ended with status %d and printed\n%s\nwanted status %d and\n%s", argv, out.ExitCode, text, status, want)
		}
	}
}

// A line that is not UTF-8 is printed in base64, which hides its words from a check of the output. The line passes the
// live check and the check for a protected credential before that.
func TestRgEvsJsonHidesNoText(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	const line = "orchard \xff\n"
	world.write(t, "note.txt", line, false)
	access := world.access(false)
	list := newTestRedactionList(t, nil, 99)
	access.Redactor = newTestRedactor(t)
	access.Redactor.SetList(list, func() bool { return true })
	query := &RgArgs{Args: []string{"--json", `\w+`, "ur://fixture/repo"}}
	encoded := base64.StdEncoding.EncodeToString([]byte(line))
	original, err := access.Search(t.Context(), query)
	if err != nil || !strings.Contains(original.Text, `"lines":{"bytes":"`+encoded+`"}`) || !strings.Contains(original.Text, `{"match":{"text":"orchard"}`) {
		t.Fatalf("printed %+v, %v", original, err)
	}
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	masked, err := access.Search(t.Context(), query)
	if err != nil || strings.Contains(masked.Text, encoded) || strings.Contains(masked.Text, "orchard") {
		t.Fatalf("printed %+v, %v", masked, err)
	}
	shown := regexp.MustCompile(`"lines":\{"bytes":"([^"]*)"`).FindStringSubmatch(masked.Text)
	if shown == nil {
		t.Fatalf("printed no line in %s", masked.Text)
	}
	if text, err := base64.StdEncoding.DecodeString(shown[1]); err != nil || !strings.HasPrefix(string(text), "[REDACTED:") {
		t.Fatalf("showed the line as %q, %v", text, err)
	}

	protected := world.access(false)
	protected.Secret = func(text []byte) bool { return strings.Contains(string(text), "orchard \xff") }
	if out, err := protected.Search(t.Context(), query); out != nil || !errors.Is(err, errHarnessDesignSecret) {
		t.Fatalf("answered %+v, %v", out, err)
	}
}

// A terminal's diagnostics are answered apart from what was found, and pass the same redaction and the same check for
// secrets; elsewhere they stay in the text.
func TestRgEvsDiagnosticsApartAreCheckedAsText(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "a.txt", "needle\n", false)
	query := &RgArgs{Args: []string{"needle", "ur://fixture/repo/orchard.txt", "ur://fixture/repo/a.txt"}}
	joined, err := world.access(false).Search(t.Context(), query)
	if err != nil || joined.Errors != "" || !strings.Contains(joined.Text, "orchard.txt: No such file") {
		t.Fatalf("joined %+v, %v", joined, err)
	}
	access := world.access(false)
	access.Apart = true
	apart, err := access.Search(t.Context(), query)
	if err != nil || apart.ExitCode != 2 || strings.Contains(apart.Text, "rg: ") || !strings.HasPrefix(apart.Errors, "rg: ") || !strings.Contains(apart.Errors, "orchard.txt: No such file") {
		t.Fatalf("apart %+v, %v", apart, err)
	}
	list := newTestRedactionList(t, nil, 99)
	access.Redactor = newTestRedactor(t)
	access.Redactor.SetList(list, func() bool { return true })
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	masked, err := access.Search(t.Context(), query)
	if err != nil || strings.Contains(masked.Errors, "orchard") || !strings.Contains(masked.Errors, "[REDACTED:") {
		t.Fatalf("masked %+v, %v", masked, err)
	}
	unmasked := world.access(false)
	unmasked.Apart = true
	unmasked.Secret = func(text []byte) bool { return strings.Contains(string(text), "orchard") }
	if out, err := unmasked.Search(t.Context(), query); out != nil || !errors.Is(err, errHarnessDesignSecret) {
		t.Fatalf("a secret in a diagnostic answered %+v, %v", out, err)
	}
}

// The output cap ends --json after a whole object, with no end or summary that would count what it left out.
func TestRgEvsJsonStopsAfterAWholeObject(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.write(t, "long.txt", strings.Repeat("foo and more\n", 2000), false)
	out, err := world.access(false).Search(t.Context(), &RgArgs{Args: []string{"--json", "foo", "ur://fixture/repo"}})
	if err != nil || out.ExitCode != 0 || out.Stop != harnessRgOutputLimit {
		t.Fatalf("answered %+v, %v", out, err)
	}
	lines := strings.Split(strings.TrimSuffix(out.Text, "\n"), "\n")
	kinds := []string{}
	for _, line := range lines[:len(lines)-1] {
		var object struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &object); err != nil {
			t.Fatalf("%q is no object: %v", line, err)
		}
		kinds = append(kinds, object.Type)
	}
	if len(kinds) < 2 || kinds[0] != "begin" || slices.ContainsFunc(kinds[1:], func(kind string) bool { return kind != "match" }) {
		t.Fatalf("printed %q", kinds)
	}
	if !strings.HasPrefix(lines[len(lines)-1], harnessRgStopPrefix) {
		t.Fatalf("ended with %q", lines[len(lines)-1])
	}
}
