//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// Runs a call that an answer offers in the shell that ur_bash has, on a file that holds content, and then once more. It answers
// what the file holds after each.
func testRunOfferedCall(t *testing.T, name string, content string, call string) (first string, second string) {
	t.Helper()
	files := bash.NewMemoryFiles(bash.DefaultSettings(), time.Now)
	run := func(script string, input string) string {
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		args := &bash.Args{Files: files, Dir: "/", Stdin: strings.NewReader(input), Stdout: stdout, Stderr: stderr, Left: func(*bash.LeftNumber) {}}
		if _, err := bash.Run(t.Context(), args, script); err != nil || stderr.Len() != 0 {
			t.Errorf("%s: %v %s", script, err, stderr)
		}
		return stdout.String()
	}
	held := harnessNoteWord(name)
	run("mkdir -p "+harnessNoteWord(path.Dir(name))+"; cat > "+held, content)
	run(call, "")
	first = run("cat "+held, "")
	run(call, "")
	return first, run("cat "+held, "")
}

// SHL-23. A call that an answer offers for a line does to that line what it says and to no other, whatever signs the line has,
// and changes nothing when it is run once more. Where that can't be said, none is offered.
func TestAnOfferedCallChangesNothingTheSecondTime(t *testing.T) {
	const name = "/evs/boat/to do.md"
	for _, one := range []struct {
		what, content string
		offer         func(line *harnessOfferedLine) string
		number        int
		want          string
		isNone        bool
	}{
		{what: "a line out", content: "- Oil the lamp\n- Oil the lamp today\n- Sweep\n", number: 1, want: "- Oil the lamp today\n- Sweep\n"},
		{what: "a line with signs", content: "a/b*c [x] $5.00 ^ it's \\n & all\nab\n", number: 1, want: "ab\n"},
		{what: "a line with a space at its end", content: "- rope \n- rope\n", number: 1, want: "- rope\n"},
		{what: "a word of another alphabet", content: "- Tau för båten\n- Tau\n", number: 1, want: "- Tau\n"},
		{what: "one of two alike", content: "- rope\n- oar\n- rope\n", number: 3, want: "- rope\n- oar\n"},
		{what: "one of two alike beside each other", content: "- rope\n- rope\n", number: 1, isNone: true},
		{what: "a line of nothing", content: "a\n\nb\n", number: 2, isNone: true},
		{what: "a long line", content: strings.Repeat("rope ", 40) + "\n", number: 1, isNone: true},
		{what: "line ends of another kind", content: "- rope\r\n- oar\r\n", number: 1, isNone: true},
		{what: "no such line", content: "- rope\n", number: 2, isNone: true},

		{what: "another line", content: "- rope\n- oar\n", number: 1, want: "- net & \\n 5/6\n- oar\n",
			offer: func(line *harnessOfferedLine) string { return line.replaceBy([]string{`- net & \n 5/6`}) }},
		{what: "two for one", content: "- rope\n- oar\n", number: 1, want: "- net\n- tar\n- oar\n", offer: func(line *harnessOfferedLine) string { return line.replaceBy([]string{"- net", "- tar"}) }},
		{what: "another line of two alike", content: "- rope\n- oar\n- rope\n", number: 3, want: "- rope\n- oar\n- net\n", offer: func(line *harnessOfferedLine) string { return line.replaceBy([]string{"- net"}) }},
		{what: "two for one of two alike", content: "- rope\n- oar\n- rope\n", number: 3, isNone: true, offer: func(line *harnessOfferedLine) string { return line.replaceBy([]string{"- net", "- tar"}) }},

		{what: "a line below", content: "# Boat\n- rope\n", number: 1, want: "# Boat\n- it's oiled\n- rope\n", offer: func(line *harnessOfferedLine) string { return line.add(false, []string{"- it's oiled"}) }},
		{what: "two lines above", content: "# Boat\n- rope\n", number: 2, want: "# Boat\n- net\n- tar\n- rope\n", offer: func(line *harnessOfferedLine) string { return line.add(true, []string{"- net", "- tar"}) }},
		{what: "a line below one of two alike", content: "- rope\n- oar\n- rope\n", number: 3, want: "- rope\n- oar\n- rope\n- net\n", offer: func(line *harnessOfferedLine) string { return line.add(false, []string{"- net"}) }},
		{what: "a line that is there", content: "- rope\n- net\n", number: 1, isNone: true, offer: func(line *harnessOfferedLine) string { return line.add(false, []string{"- net"}) }},

		{what: "a name for another", content: "at Pier 6, Pier 63 and Pier 6.\n", want: "at Dock 9, Pier 63 and Dock 9.\n", offer: func(line *harnessOfferedLine) string {
			return harnessOfferedSwap([]string{name}, line.content, "Pier 6", "Dock 9")
		}},
		{what: "words beside longer ones", content: "old lamp, old lamps\n", want: "new light, old lamps\n", offer: func(line *harnessOfferedLine) string {
			return harnessOfferedSwap([]string{name}, line.content, "old lamp", "new light")
		}},
		{what: "a name with signs", content: "to 5/6 A.B*\n5/6 AxB\n", want: "to C&D/1\n5/6 AxB\n", offer: func(line *harnessOfferedLine) string {
			return harnessOfferedSwap([]string{name}, line.content, "5/6 A.B*", "C&D/1")
		}},
		{what: "a name with the old one in it", content: "at Pier 6\n", isNone: true, offer: func(line *harnessOfferedLine) string {
			return harnessOfferedSwap([]string{name}, line.content, "Pier 6", "Pier 6 A")
		}},
		{what: "a number beside a longer word", content: "at Pier 6 and SoPier 6\n", isNone: true, offer: func(line *harnessOfferedLine) string {
			return harnessOfferedSwap([]string{name}, line.content, "Pier 6", "Dock 9")
		}},
	} {
		if one.offer == nil {
			one.offer = (*harnessOfferedLine).takeOut
		}
		call := one.offer(&harnessOfferedLine{name: name, content: one.content, number: one.number})
		if (call == "") != one.isNone {
			t.Errorf("%s: it offers %q", one.what, call)
		}
		if call == "" {
			continue
		}
		if first, second := testRunOfferedCall(t, name, one.content, call); first != one.want || second != one.want {
			t.Errorf("%s, by %s: %q and then %q, want %q", one.what, call, first, second, one.want)
		}
	}
}
