package urbash

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

func runUndo(t *testing.T, evs *fakeEvs, script string) *fakeRun {
	t.Helper()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	inner := func(_ context.Context, call *bash.Call) int {
		fmt.Fprintf(call.Stdout, "asked %q\n", call.Args)
		return 0
	}
	status, err := Run(t.Context(), &Args{Evs: evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Commands: map[string]bash.Command{"ur": inner, "evs": inner}, HasUndo: true,
		Now: time.Now, Stdout: stdout, Stderr: stderr}, script)
	return &fakeRun{stdout: stdout.String(), stderr: stderr.String(), status: status, err: err}
}

// Undoing one version puts back what it took out where that stood, and keeps what came since. Where the place can't be told
// nothing is done, and it shows the lines.
func TestUndoOfOneVersionKeepsWhatCameSince(t *testing.T) {
	const whole, spare = "# Shed\n- lamp\n- rope\n\n## Spare\n- two lamps, in the box\n- one rope, lent\n", "\n## Spare\n- two lamps, in the box\n- one rope, lent\n"
	for _, one := range []struct {
		name     string
		versions []string
		undo     int
		want     string
		says     string
	}{
		{name: "the end, and a change since", undo: 2,
			versions: []string{whole, strings.TrimSuffix(whole, spare), "# Shed\n- lamp, green\n- rope\n"}, want: strings.Replace(whole, "- lamp\n", "- lamp, green\n", 1)},
		{name: "the end, whose line before was changed since", undo: 2,
			versions: []string{whole, strings.TrimSuffix(whole, spare), "# Shed\n- lamp\n- rope, 20 m\n"}, want: strings.Replace(whole, "- rope\n", "- rope, 20 m\n", 1)},
		{name: "the end, to which a line was added since", undo: 2,
			versions: []string{whole, strings.TrimSuffix(whole, spare), "# Shed\n- lamp\n- rope\n- tar\n"}, want: strings.Replace(whole, "- rope\n", "- rope\n- tar\n", 1)},
		{name: "the middle", undo: 2,
			versions: []string{"a\nb\nc\nd\ne\n", "a\nb\ne\n", "a\nb\ne\nf\n"}, want: "a\nb\nc\nd\ne\nf\n"},
		{name: "the middle, whose line before is gone", undo: 2,
			versions: []string{"a\nb\nc\nd\ne\n", "a\nb\ne\n", "a\ne\n"}, want: "a\nc\nd\ne\n"},
		{name: "the start", undo: 2, versions: []string{"a\nb\nc\n", "b\nc\n", "b\nc\nd\n"}, want: "a\nb\nc\nd\n"},
		{name: "lines that it changed", undo: 2,
			versions: []string{"a\nold\nc\n", "a\nnew\nc\n", "z\na\nnew\nc\n"}, want: "z\na\nold\nc\n"},
		{name: "lines that it added", undo: 2,
			versions: []string{"a\nc\n", "a\nb\nc\n", "a\nb\nc\nd\n"}, want: "a\nc\nd\n"},
		// the newest one always, to the byte
		{name: "the newest", undo: 2, versions: []string{"a\r\nb", "a\r\n"}, want: "a\r\nb"},
		{name: "twice", undo: 2, versions: []string{whole, strings.TrimSuffix(whole, spare), whole},
			says: "nothing was changed: what version 2 took out is back already: lines 5, 6 and 7 are from it\n"},
		{name: "half of it is back, and without its mark", undo: 2,
			versions: []string{whole, strings.TrimSuffix(whole, spare), "# Shed\n- lamp\nTwo lamps\none rope, lent\n"},
			says:     "nothing was changed: a part of what version 2 took out is back already: line 4 is from it, and the rest isn't. Undo the version that brought it first, or take it out. Version 2 took out:\n  5 - \"## Spare\"\n  6 - \"- two lamps, in the box\"\n  7 - \"- one rope, lent\"\nThe file as it was before version 2: ur evs read /evs/notes/shed.md --version 1\n"},
		{name: "changed again since", undo: 2, versions: []string{"a\nold\nc\n", "a\nnew\nc\n", "a\nnewer\nc\n"},
			says: "nothing was changed: what version 2 put there was changed again since, or lines were added between. Version 2 changed these lines:\n  2 - \"old\"\n  2 + \"new\"\n"},
		{name: "no line of its place is left", undo: 2, versions: []string{"a\nb\nc\nd\n", "a\nd\n", "x\ny\nz\n"},
			says: "nothing was changed: the lines around what version 2 took out are gone too, so its place isn't known. It took out:\n  2 - \"b\"\n  3 - \"c\"\n"},
		{name: "the first", undo: 1, versions: []string{"a\n", "b\n"},
			says: "nothing was changed: version 1 made the file, or what stood before it can't be read: ur evs history /evs/notes/shed.md\n"},
		{name: "one that never was", undo: 7, versions: []string{"a\n", "b\n"}, says: "nothing was changed: there is no version 7 of it to read: ur evs history /evs/notes/shed.md\n"},
	} {
		evs := newFakeEvs()
		evs.lastPush = 0
		for _, text := range one.versions {
			evs.put(notesId, "shed.md", text)
		}
		evs.pushes = nil
		run := runUndo(t, evs, fmt.Sprintf("ur evs undo shed.md --version %d", one.undo))
		got, now := evs.text(notesId, "shed.md"), one.versions[len(one.versions)-1]
		if one.says != "" {
			if got != now || run.status != 1 || !strings.HasPrefix(run.stderr, "ur evs undo: /evs/notes/shed.md: "+one.says) || len(evs.pushes) != 0 {
				t.Errorf("%s: %d, %q, %q", one.name, run.status, run.stderr, got)
			}
			continue
		}
		if got != one.want || run.status != 0 || run.stderr != "" {
			t.Errorf("%s: %d, %q\ngot\n%s\nwant\n%s", one.name, run.status, run.stderr, got, one.want)
		}
	}
}

// undo takes one file of EVS and its version, however they are written. revert and restore of a version have two meanings,
// and are answered with both calls. All else goes to the caller's own ur.
func TestUndoIsReadByItsWords(t *testing.T) {
	const usage = "ur evs undo: usage: ur evs undo <path> --version <n> [--line <n>]\n"
	for script, want := range map[string]struct {
		status int
		stdout string
		stderr string
	}{
		"ur evs undo --version=v2 'my shed.md' && cat 'my shed.md'": {stdout: "a\nb\n"},
		"evs undo ur://notes/my\\ shed.md --version 2; cat my*":     {stdout: "a\nb\n"},
		"ur evs undo":                                {status: 2, stderr: usage},
		"ur evs undo todo.md --version two":          {status: 2, stderr: usage},
		"ur evs undo todo.md --version 2 --line two": {status: 2, stderr: usage},
		"ur evs undo todo.md --version 2 --line 3-2": {status: 2, stderr: usage},
		"ur evs undo todo.md":                        {status: 2, stderr: "ur evs undo: which version's change? ur evs history todo.md says what each one changed. Then: ur evs undo todo.md --version <n>\n"},
		"ur evs undo 2026 --version 2":               {status: 1, stderr: "ur evs undo: /evs/notes/2026: nothing was changed: it is a folder: name one file\n"},
		"ur evs undo /tmp/a --version 2":             {status: 1, stderr: "ur evs undo: /tmp/a: nothing was changed: it isn't under /evs, and only a file there has versions\n"},
		"ur evs undo gone.md --version 2":            {status: 1, stderr: "ur evs undo: /evs/notes/gone.md: nothing was changed: it isn't there now. What each version of it was: ur evs history /evs/notes/gone.md\n"},
		"ur evs revert 'my shed.md' --version 2": {status: 2, stderr: "ur evs revert: nothing was changed, since it can mean two things.\n" +
			"To undo what version 2 did and keep all that came since: ur evs undo 'my shed.md' --version 2\n" +
			"To have the whole file as it was at version 2 again: ur evs read 'my shed.md' --version 2 > 'my shed.md'\n"},
		"ur evs restore notes": {stdout: "asked [\"evs\" \"restore\" \"notes\"]\n"},
		"ur evs history undo":  {stdout: "asked [\"evs\" \"history\" \"undo\"]\n"},
		"ur undo":              {stdout: "asked [\"undo\"]\n"},
	} {
		evs := newFakeEvs()
		evs.lastPush = 0
		evs.put(notesId, "my shed.md", "a\nb\n")
		evs.put(notesId, "my shed.md", "a\n")
		if run := runUndo(t, evs, script); run.status != want.status || run.stdout != want.stdout || run.stderr != want.stderr {
			t.Errorf("%s: %d %q %q, expected %d %q %q", script, run.status, run.stdout, run.stderr, want.status, want.stdout, want.stderr)
		}
	}
}

// One line of what a version did is undone by its number as that version left it, beside others that it changed and stay, and
// after what came since.
func TestUndoOfOneLineKeepsTheOthers(t *testing.T) {
	const before, after = "at Pier 6\nrope\nat Pier 63\nat Pier 6\n", "at Dock 9\nrope\nat Dock 93\nat Dock 9\n"
	for _, one := range []struct {
		name     string
		versions []string
		lines    string
		want     string
		says     string
	}{
		{name: "the newest", versions: []string{before, after}, lines: "--line 3", want: "at Dock 9\nrope\nat Pier 63\nat Dock 9\n"},
		{name: "beside one that it changed too", versions: []string{before, after}, lines: "--line=4", want: "at Dock 9\nrope\nat Dock 93\nat Pier 6\n"},
		{name: "with a line above it since", versions: []string{before, after, "new\n" + after}, lines: "--line 3", want: "new\nat Dock 9\nrope\nat Pier 63\nat Dock 9\n"},
		{name: "two of them", versions: []string{before, after}, lines: "--line 1,3", want: "at Pier 6\nrope\nat Pier 63\nat Dock 9\n"},
		{name: "two in two words", versions: []string{before, after}, lines: "--line 1 --line 3", want: "at Pier 6\nrope\nat Pier 63\nat Dock 9\n"},
		{name: "some in a row", versions: []string{before, after}, lines: "--lines 2-4", want: "at Dock 9\nrope\nat Pier 63\nat Pier 6\n"},
		{name: "a line that it added", versions: []string{"a\nc\n", "a\nb\nc\nd\n"}, lines: "--line 2", want: "a\nc\nd\n"},
		// the last line ends as it did, or as it does now where it isn't the one that comes back
		{name: "the last one of a text without a newline at its end", versions: []string{"a\nat Pier 63", "b\nat Dock 93"}, lines: "--line 2", want: "b\nat Pier 63"},
		{name: "another one of such a text", versions: []string{"a\nat Pier 63", "b\nat Dock 93"}, lines: "--line 1", want: "a\nat Dock 93"},
		{name: "a last line without a newline, with one since", versions: []string{"a\nat Pier 63", "a\nat Dock 93", "a\nat Dock 93\nc\n"}, lines: "--line 2", want: "a\nat Pier 63\nc\n"},
		{name: "one that it left alone", versions: []string{before, after}, lines: "--line 2",
			says: "nothing was changed: version 2 put nothing at that line. It changed these lines:\n  1 - \"at Pier 6\"\n  1 + \"at Dock 9\"\n  3 - \"at Pier 63\"\n  4 - \"at Pier 6\"\n  3 + \"at Dock 93\"\n  4 + \"at Dock 9\"\n"},
		{name: "changed again since", versions: []string{before, after, strings.Replace(after, "93", "94", 1)}, lines: "--line 3",
			says: "nothing was changed: what version 2 put there was changed again since, or lines were added between. Version 2 changed these lines:\n  3 - \"at Pier 63\"\n  3 + \"at Dock 93\"\n"},
	} {
		evs := newFakeEvs()
		evs.lastPush = 0
		for _, text := range one.versions {
			evs.put(notesId, "shed.md", text)
		}
		run := runUndo(t, evs, "ur evs undo shed.md --version 2 "+one.lines)
		got := evs.text(notesId, "shed.md")
		if one.says != "" {
			if got != one.versions[len(one.versions)-1] || run.status != 1 || !strings.HasPrefix(run.stderr, "ur evs undo: /evs/notes/shed.md: "+one.says) {
				t.Errorf("%s: %d, %q, %q", one.name, run.status, run.stderr, got)
			}
			continue
		}
		if got != one.want || run.status != 0 || run.stderr != "" {
			t.Errorf("%s: %d, %q\ngot\n%s\nwant\n%s", one.name, run.status, run.stderr, got, one.want)
		}
	}
}
