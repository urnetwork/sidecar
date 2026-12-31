//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/calc"
)

// The files of a script for ur calc.
type testNoteCalcFiles struct {
	script *testNoteScript
	repoId Id
}

func (self *testNoteCalcFiles) Find(_ context.Context, word string) (*calc.File, error) {
	return &calc.File{Name: word, IsThere: strings.HasPrefix(word, "/evs/")}, nil
}

func (self *testNoteCalcFiles) Open(_ context.Context, name string) (io.ReadCloser, error) {
	text, _ := self.script.read(self.repoId, strings.TrimPrefix(name, "/evs/shed/"))
	return io.NopCloser(strings.NewReader(text)), nil
}

// ur calc says itself how many rows and which days each of several files has, so that no line beside its output says it
// again.
func TestShellLeavesOutWhatCalcSaid(t *testing.T) {
	reckon := func(isHeard bool, calls ...[]string) (string, *harnessShellResult) {
		world := newTestNoteWorld(t)
		own := world.network.identity.SidecarId
		world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
		world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
		world.repo.put("2/b.csv", "day,who,sum\n2026-05-04,Orin,3\n2026-06-04,Wren,1\n", own, &EvsPushProvenance{})
		world.repo.put("3/a.csv", "who,sum\nOrin,3\n", own, &EvsPushProvenance{})
		world.repo.put("4/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
		return world.answer(t, "ur calc", func(script *testNoteScript) {
			stdout, stderr := &strings.Builder{}, &strings.Builder{}
			for _, words := range calls {
				script.end.Status = calc.Run(script.ctx, &calc.Args{Words: words, Files: &testNoteCalcFiles{script: script, repoId: world.repoId}, Stdout: stdout, Stderr: stderr, HasHeader: ToolTableHasHeader})
			}
			if script.end.Stdout = stdout.String(); isHeard {
				script.end.Stderr = stderr.String()
			}
		})
	}
	// the lines on versions are another test's
	withoutOlder := func(files string) string {
		return strings.Join(slices.DeleteFunc(strings.Split(files, "\n"), func(line string) bool { return strings.Contains(line, " are kept: ") }), "\n")
	}
	for _, one := range []struct {
		calls [][]string
		// What stands beside the output, and what would where calc said nothing of its files.
		want   string
		silent string
	}{
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv", "/evs/shed/4/a.csv"}}, "The 2 tables have the same columns, day,who,sum; no row stands in both",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/4/a.csv  1 row, 2026-05-04\n  the same columns, day,who,sum; no row stands in both"},
		{[][]string{{"sum(sum)", "/evs/shed/2/a.csv", "/evs/shed/2/b.csv", "--by", "file"}}, "The 2 tables have the same columns, day,who,sum; 1 row stands in both",
			"/evs/shed/2/a.csv  1 row, 2026-05-04\n/evs/shed/2/b.csv  2 rows, 2026-05-04 to 2026-06-04\n  the same columns, day,who,sum; 1 row stands in both"},
		// what calc doesn't say stays
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv", "/evs/shed/2/a.csv"}}, "/evs/shed/2/a.csv  In its folder: b.csv\n  the same columns, day,who,sum; no row stands in both",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/2/a.csv  1 row, 2026-05-04. In its folder: b.csv\n  the same columns, day,who,sum; no row stands in both"},
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv", "/evs/shed/3/a.csv"}}, "/evs/shed/1/a.csv  columns day,who,sum\n/evs/shed/3/a.csv  columns who,sum",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09; columns day,who,sum\n/evs/shed/3/a.csv  1 row; columns who,sum"},
		// and all of it where each file had a call of its own
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv"}, {"sum(sum)", "/evs/shed/4/a.csv"}},
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/4/a.csv  1 row, 2026-05-04\n  the same columns, day,who,sum; no row stands in both",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/4/a.csv  1 row, 2026-05-04\n  the same columns, day,who,sum; no row stands in both"},
	} {
		_, result := reckon(true, one.calls...)
		if files := withoutOlder(result.Files); files != one.want {
			t.Errorf("%q: got\n%s\nwant\n%s", one.calls, files, one.want)
		}
		_, result = reckon(false, one.calls...)
		if files := withoutOlder(result.Files); files != one.silent {
			t.Errorf("%q, its messages unheard: got\n%s\nwant\n%s", one.calls, files, one.silent)
		}
	}
}

// The files of a call of ur calc by their names.
type testNoteCalcTexts map[string]string

func (self testNoteCalcTexts) Find(_ context.Context, word string) (*calc.File, error) {
	_, isThere := self[word]
	found := &calc.File{Name: word, IsThere: isThere}
	for name := range self {
		if strings.HasPrefix(word, "/evs/") && !isThere {
			found.Neighbours = append(found.Neighbours, name)
		}
	}
	return found, nil
}

func (self testNoteCalcTexts) Open(_ context.Context, name string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(self[name])), nil
}

// What a call of ur calc says beside its answer.
func testCalcSays(t *testing.T, files map[string]string, words ...string) string {
	t.Helper()
	stderr := &strings.Builder{}
	calc.Run(t.Context(), &calc.Args{Words: words, Files: testNoteCalcTexts(files), Stdout: io.Discard, Stderr: stderr, HasHeader: ToolTableHasHeader})
	return stderr.String()
}
