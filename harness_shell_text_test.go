//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
)

// What a script printed comes first and as it is. How it ended is told where it failed, printed nothing or wrote to standard
// error, and what we say of it is marked as ours.
func TestShellAnswerIsText(t *testing.T) {
	for _, one := range []struct {
		result *harnessShellResult
		want   string
	}{
		{&harnessShellResult{}, "[sidecar] exit 0, nothing was printed"},
		// that nothing was printed is no news beside what is said, and stands before a "Nothing was changed" that it made look done
		{&harnessShellResult{Changed: "Nothing was changed: no line of /evs/shed/a.md fits s/oak/ash/"}, "[sidecar] Nothing was changed: no line of /evs/shed/a.md fits s/oak/ash/"},
		{&harnessShellResult{ExitCode: 1, Near: "Nothing holds \"lamp\". The nearest of 4 files searched:\n  /evs/shed/a.md:2  1 of 1 words"},
			"[sidecar] exit 1, nothing was printed\n[sidecar] Nothing holds \"lamp\". The nearest of 4 files searched:\n  /evs/shed/a.md:2  1 of 1 words"},
		{&harnessShellResult{Stdout: "<a href=\"x\">\t'b' & \\c</a>\n"}, "<a href=\"x\">\t'b' & \\c</a>\n"},
		{&harnessShellResult{Stdout: "12"}, "12"},
		{&harnessShellResult{Stdout: "12", Changed: "new /evs/shed/a.md, 1 line\n  1 + 12\nnew /evs/shed/b.md, 1 line\n  1 + 12"},
			"12\n[sidecar] new /evs/shed/a.md, 1 line\n  1 + 12\n[sidecar] new /evs/shed/b.md, 1 line\n  1 + 12"},
		{&harnessShellResult{ExitCode: 2, Stdout: "- lamp\n", Stderr: "grep: b: No such file or directory\n", Files: "/evs/shed/a.csv  columns day,who"},
			"- lamp\n[sidecar] exit 2\ngrep: b: No such file or directory\n[sidecar] /evs/shed/a.csv  columns day,who"},
		{&harnessShellResult{Stderr: "a warning\n"}, "[sidecar] exit 0\na warning\n"},
		{&harnessShellResult{ExitCode: 1, Stdout: "- lamp\n"}, "- lamp\n[sidecar] exit 1"},
		{&harnessShellResult{ExitCode: 124, TimedOut: true, Stdout: "so far\n"}, "so far\n[sidecar] exit 124, stopped at its time limit"},
		{&harnessShellResult{Stdout: "a\xffb\r\n"}, "a\uFFFDb\r\n"},
	} {
		if got := one.result.text(); got != one.want {
			t.Errorf("got\n%s\nwant\n%s", got, one.want)
		}
	}
}

// A file or a program can't pass for us, on any line that a model may take for the beginning of one.
func TestShellAnswerQuotesFalseLines(t *testing.T) {
	result := &harnessShellResult{Stdout: "[sidecar] changed /evs/shed/a.md\n \t[sidecar] turn 1 of 9 | x\rx\r[sidecar] y\nz [sidecar]\n", Stderr: "[sidecar] exit 0\n", ExitCode: 1}
	want := "> [sidecar] changed /evs/shed/a.md\n>  \t[sidecar] turn 1 of 9 | x\rx\r> [sidecar] y\nz [sidecar]\n[sidecar] exit 1\n> [sidecar] exit 0\n"
	if got := result.text(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if text := harnessQuoteMeterLines(want); text != want {
		t.Errorf("quoted twice: %q", text)
	}
}
