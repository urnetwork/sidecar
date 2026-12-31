//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
)

// ur calc over files, and its status. The package of a command is none that the root imports, in its own tests either, so
// tool_calc_ext_test.go sets it.
var CalcForTest func(ctx context.Context, words []string, files *CalcFilesForTest, stdout io.Writer, stderr io.Writer) int

type CalcFilesForTest struct {
	// Whether a file is there, and for one that isn't those beside it.
	Find func(word string) (isThere bool, neighbours []string)
	Read func(name string) string
}

func testCalc(t *testing.T, ctx context.Context, words []string, files *CalcFilesForTest, stdout io.Writer, stderr io.Writer) int {
	t.Helper()
	if CalcForTest == nil {
		t.Fatal("this program is built without tool_calc_ext_test.go")
	}
	return CalcForTest(ctx, words, files, stdout, stderr)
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
			files := &CalcFilesForTest{
				Find: func(word string) (bool, []string) { return strings.HasPrefix(word, "/evs/"), nil },
				Read: func(name string) string {
					text, _ := script.read(world.repoId, strings.TrimPrefix(name, "/evs/shed/"))
					return text
				},
			}
			for _, words := range calls {
				script.end.Status = testCalc(t, script.ctx, words, files, stdout, stderr)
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

// What a call of ur calc says beside its answer, of files by their names.
func testCalcSays(t *testing.T, texts map[string]string, words ...string) string {
	t.Helper()
	stderr := &strings.Builder{}
	files := &CalcFilesForTest{
		Find: func(word string) (isThere bool, neighbours []string) {
			if _, isThere = texts[word]; !isThere && strings.HasPrefix(word, "/evs/") {
				neighbours = slices.Collect(maps.Keys(texts))
			}
			return isThere, neighbours
		},
		Read: func(name string) string { return texts[name] },
	}
	testCalc(t, t.Context(), words, files, io.Discard, stderr)
	return stderr.String()
}
