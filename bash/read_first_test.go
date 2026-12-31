package bash

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// What a script prints and says of its files, in an agent's session where isAgent.
func readFirstRun(t *testing.T, files Files, isAgent bool, script string) (stdout string, stderr string, said []string) {
	t.Helper()
	out, errors := &strings.Builder{}, &strings.Builder{}
	args := &Args{Files: files, Dir: "/tmp", Stdout: out, Stderr: errors, Say: func(text string) { said = append(said, text) }}
	if isAgent {
		args.ReadsFirst = args.Say
	}
	if _, err := Run(t.Context(), args, script); err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	return out.String(), errors.String(), said
}

func readFirstFiles(t *testing.T) *MemoryFiles {
	t.Helper()
	files := NewMemoryFiles(DefaultSettings(), time.Now)
	if err := files.Mkdir(t.Context(), "/tmp"); err != nil {
		t.Fatal(err)
	}
	return files
}

// SHL-24. In an agent's session a command has what stood in the file that it writes, by whatever way the file is named, and the
// file is written once it has ended.
func TestAnAgentsCommandReadsAFileBeforeItWritesIt(t *testing.T) {
	const first = "read /tmp/f before writing it"
	for _, one := range []struct {
		script string
		// What f holds then, of "b", "a" and "c", each in a line.
		holds string
		said  []string
	}{
		{script: `sort f > f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `sort f >| f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `sort < f > f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `cat f | sort > f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `cat f | grep -v b | sort -r > f`, holds: "c\na\n", said: []string{first}},
		{script: `sort f | tee f > /dev/null`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `sort f | tee f | head -n 1 > /dev/null`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `awk '{print NR $0}' /tmp/f > ./f`, holds: "1b\n2a\n3c\n", said: []string{first}},
		{script: `x=f; sort "$x" > $x`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `x=f; sort "${x%.md}" > "${x%.md}"`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `order() { sort "$1" > "$1"; }; order f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `for x in f; do sort $x > $x; done`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `eval 'sort f > f'`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `bash -c 'sort f > f'`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `{ echo top; cat f; } > f`, holds: "top\nb\na\nc\n", said: []string{first}},
		{script: `while read x; do echo "- $x"; done < f > f`, holds: "- b\n- a\n- c\n", said: []string{first}},
		{script: `for x in $(cat f); do echo "- $x"; done > f`, holds: "- b\n- a\n- c\n", said: []string{first}},
		{script: `echo "$(sort f)" > f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `set -u; true && sort f > f && sort -r f > f`, holds: "c\nb\na\n", said: []string{first}},
		{script: `{ sort f; exit 0; } > f`, holds: "a\nb\nc\n", said: []string{first}},
		{script: `cp f g; sort f > f; sort g > g`, holds: "a\nb\nc\n", said: []string{"read /tmp/f and /tmp/g before writing them"}},
		// its own change stays, where it prints nothing
		{script: `sed -i s/b/x/ f > f`, holds: "x\na\nc\n"},
		// it ended well and printed nothing
		{script: `awk '{}' f > f`, said: []string{first}},
		// what fails leaves the file
		{script: `awk '{' f > f`, holds: "b\na\nc\n", said: []string{"/tmp/f stays as it was: awk ended with exit 1"}},
		{script: `awk '{exit 3}' f | sort > f`, holds: "b\na\nc\n", said: []string{"/tmp/f stays as it was: awk ended with exit 3"}},
		{script: `awk '{exit 3}' f | tee f`, holds: "b\na\nc\n", said: []string{"/tmp/f stays as it was: awk ended with exit 3"}},
		{script: `set -e; { cat f; false; } > f; echo no`, holds: "b\na\nc\n", said: []string{"/tmp/f stays as it was: the command ended with exit 1"}},
		{script: `grep x f > f`, holds: "b\na\nc\n", said: []string{"/tmp/f stays as it was: grep ended with exit 1"}},
		// nothing was found, which is an answer
		{script: `grep x f | sort > f`, said: []string{first}},
		// as in any shell: what adds to the file, what names it without reading it, and what a pattern brings
		{script: `echo d >> f`, holds: "b\na\nc\nd\n"},
		{script: `echo f > f`, holds: "f\n"},
		{script: `basename f > f`, holds: "f\n"},
		{script: `{ basename f; false; } > f`, holds: "f\n"},
		{script: `echo new > g; cat [fg] > f`, holds: "new\n"},
		{script: `sort f 2> f`, said: []string{"/tmp/f is empty"}},
		{script: `cat g > f 2> /dev/null`},
	} {
		files := readFirstFiles(t)
		_, _, said := readFirstRun(t, files, true, "printf 'b\\na\\nc\\n' > f\n"+one.script)
		if holds, _, _ := readFirstRun(t, files, false, "cat f"); holds != one.holds || !slices.Equal(said, one.said) {
			t.Errorf("%s\nholds %q, said %q\nwant  %q, said %q", one.script, holds, said, one.holds, one.said)
		}
	}
}

// SHL-24. A person's shell empties the file first, as bash does, and says why the command found nothing in it.
func TestAPersonsCommandFindsItsFileEmptied(t *testing.T) {
	const emptied = "/tmp/f was emptied before %r read it, since %w empties its file first: write to another file, then mv that one over it"
	why := func(reader string, by string) []string {
		return []string{strings.NewReplacer("%r", reader, "%w", by).Replace(emptied)}
	}
	for _, one := range []struct {
		script string
		holds  string
		said   []string
	}{
		{script: `sort f > f`, said: why("sort", ">")},
		{script: `sort < f > f`, said: why("its command", ">")},
		{script: `sort f > f; cat f`, said: why("sort", ">")},
		{script: `tee f < f`, said: why("its command", "tee")},
		{script: `basename f > f`, holds: "f\n"},
		// bash expands the words of a command before it opens its file
		{script: `echo "$(cat f)" > f`, holds: "b\na\n"},
		{script: `printf '%s\n' $(sort f) > f`, holds: "a\nb\n"},
		{script: `true $(cat f) > f`},
		{script: `x=$(cat f) > f; echo "$x" > f`, holds: "b\na\n"},
	} {
		files := readFirstFiles(t)
		_, _, said := readFirstRun(t, files, false, "printf 'b\\na\\n' > f\n"+one.script)
		if holds, _, _ := readFirstRun(t, files, false, "cat f"); holds != one.holds || !slices.Equal(said, one.said) {
			t.Errorf("%s\nholds %q, said %q\nwant  %q, said %q", one.script, holds, said, one.holds, one.said)
		}
	}
}

// SHL-24. A script that a limit or a fault of ours cuts off says what it did with its files, and which stay as they were.
func TestACutOffScriptSaysWhatItLeft(t *testing.T) {
	const first, stays = "read /tmp/f before writing it", "/tmp/f stays as it was: the script was cut off"
	const emptied = "/tmp/f was emptied before sort read it, since > empties its file first: write to another file, then mv that one over it"
	for _, one := range []struct {
		isAgent bool
		script  string
		status  int
		holds   string
		said    []string
	}{
		{isAgent: true, script: "{ sort f; crash; } > f", status: StatusCrashed, holds: "b\na\n", said: []string{stays}},
		{isAgent: true, script: "{ sort f; seq 9999 >&2; } > f", status: StatusLimit, holds: "b\na\n", said: []string{stays}},
		{isAgent: true, script: "bash -c '{ sort f; crash; } > f'", status: StatusCrashed, holds: "b\na\n", said: []string{stays}},
		{isAgent: true, script: "sort f > f; crash", status: StatusCrashed, holds: "a\nb\n", said: []string{first}},
		{isAgent: true, script: "sort f > f; seq 9999", status: StatusLimit, holds: "a\nb\n", said: []string{first}},
		{isAgent: true, script: "echo x > f; crash", status: StatusCrashed, holds: "x\n"},
		{script: "sort f > f; crash", status: StatusCrashed, said: []string{emptied}},
		{script: "sort f > f; seq 9999", status: StatusLimit, said: []string{emptied}},
	} {
		files, said := readFirstFiles(t), []string{}
		readFirstRun(t, files, false, "printf 'b\\na\\n' > f")
		settings := DefaultSettings()
		settings.OutputByteCount = 1000
		args := &Args{Settings: settings, Files: files, Dir: "/tmp", Say: func(text string) { said = append(said, text) },
			Commands: map[string]Command{"crash": func(context.Context, *Call) int { panic("oar") }}}
		if one.isAgent {
			args.ReadsFirst = args.Say
		}
		status, err := Run(t.Context(), args, one.script)
		if holds, _, _ := readFirstRun(t, files, false, "cat f"); err == nil || status != one.status || holds != one.holds || !slices.Equal(said, one.said) {
			t.Errorf("%s: %d, %v\nholds %q, said %q\nwant  %q, said %q", one.script, status, err, holds, said, one.holds, one.said)
		}
	}
}

// SHL-24. A file that can't be written stops its command before it runs, and one that isn't saved in the end fails it.
func TestAReadFileThatCannotBeWritten(t *testing.T) {
	for _, one := range []struct {
		isAgent bool
		script  string
		stdout  string
		stderr  string
	}{
		{isAgent: true, script: "echo x > f; chmod 444 f; sort f > f; echo $?; cat f", stdout: "1\nx\n", stderr: "bash: line 1: f: Permission denied\n"},
		{script: "echo x > f; chmod 444 f; echo \"$(cat f)\" > f; echo $?; cat f", stdout: "1\nx\n", stderr: "bash: line 1: f: Permission denied\n"},
		{isAgent: true, script: "sort refused > refused; echo $?", stdout: "1\n", stderr: "bash: line 1: refused: the file changed since it was read\n"},
		{isAgent: true, script: "sort refused | tee refused; echo $?", stdout: "x\n1\n", stderr: "tee: refused: the file changed since it was read\n"},
		// errors that were to go into the file aren't lost with it
		{isAgent: true, script: "echo x > f; ls f none > f 2>&1; echo $?", stdout: "2\n", stderr: ""},
		{isAgent: true, script: "echo x > f; cat f none > f 2>&1; echo $?; cat f", stdout: "1\nx\n", stderr: "x\ncat: none: No such file or directory\n"},
	} {
		inner := readFirstFiles(t)
		if _, _, said := readFirstRun(t, inner, false, "echo x > refused"); len(said) != 0 {
			t.Fatal(said)
		}
		stdout, stderr, _ := readFirstRun(t, &refusingFiles{MemoryFiles: inner}, one.isAgent, one.script)
		if stdout != one.stdout || stderr != one.stderr {
			t.Errorf("%s\ngot  %q %q\nwant %q %q", one.script, stdout, stderr, one.stdout, one.stderr)
		}
	}
}

// SHL-24. Where a script printed nothing and a file that it was to read is empty, an agent is told so.
func TestAnEmptyFileIsNamedWhereNothingWasPrinted(t *testing.T) {
	for script, want := range map[string]string{
		"cat f":                             "/tmp/f is empty",
		"sort < f":                          "/tmp/f is empty",
		"cat f | sort":                      "/tmp/f is empty",
		"cat f 'g h'":                       "/tmp/f and '/tmp/g h' are empty",
		"cat f; echo x":                     "",
		"cat f none":                        "",
		"cat *":                             "/tmp/f and '/tmp/g h' are empty",
		"grep -r x .":                       "",
		"cat /dev/null":                     "",
		"echo x > one; cat one > /dev/null": "",
	} {
		files := readFirstFiles(t)
		readFirstRun(t, files, false, ": > f; : > 'g h'")
		if _, _, said := readFirstRun(t, files, true, script); strings.Join(said, "\n") != want {
			t.Errorf("%s: said %q, want %q", script, said, want)
		}
		if _, _, said := readFirstRun(t, files, false, script); len(said) != 0 {
			t.Errorf("%s: a person was told %q", script, said)
		}
	}
}
