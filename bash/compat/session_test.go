package compat

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// Types a script a line at a time, as a person does, and answers what came of it.
func typeScript(t *testing.T, files bash.Files, script string) *Answer {
	t.Helper()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	session, err := bash.NewSession(ctx, &bash.Args{Files: files, Dir: StartFolder, Env: Environment, Interfaces: Interfaces,
		Now: func() time.Time { return RunTime }, Zone: time.UTC, Stdout: stdout, Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	text, left := "", false
	lines := strings.SplitAfter(script+"\n", "\n")
	for i, line := range lines[:len(lines)-1] {
		if text += line; session.NeedsMore(text) && i < len(lines)-2 {
			continue
		}
		if _, left, err = session.Run(ctx, text); err != nil {
			t.Errorf("%s\n%v", script, err)
		}
		if text = ""; left {
			break
		}
	}
	status, err := session.Close(ctx)
	if err != nil {
		t.Errorf("%s\n%v", script, err)
	}
	return &Answer{Stdout: Text(stdout.Bytes()), Stderr: Text(stderr.Bytes()), Status: status}
}

// Runs a script as a file, and answers what came of it as it is said to a person who typed it: without the numbers of
// lines, and without the line itself after a mistake in it.
func runFile(t *testing.T, files bash.Files, script string) *Answer {
	t.Helper()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	status, err := bash.Run(t.Context(), &bash.Args{Files: files, Dir: StartFolder, Env: Environment, IsFile: true, Interfaces: Interfaces,
		Now: func() time.Time { return RunTime }, Zone: time.UTC, Stdout: stdout, Stderr: stderr}, script+"\n")
	if err != nil {
		t.Errorf("%s\n%v", script, err)
	}
	asTyped := func(text string) string {
		return numberedLine.ReplaceAllString(numberedMistake.ReplaceAllString(text, "$1"), "bash: $1")
	}
	return &Answer{Stdout: asTyped(stdout.String()), Stderr: asTyped(stderr.String()), Status: status}
}

var (
	numberedLine = regexp.MustCompile(`(?m)^bash: ((?:eval: |exit trap: )?)line \d+: `)
	// The first of the lines that a mistake is said in, and those after it.
	numberedMistake = regexp.MustCompile("(?m)^(bash: line \\d+: (?:syntax error|unexpected EOF|conditional binary).*\n)(?:bash: line \\d+: (?:`|syntax error).*\n)+")
)

// Cases that a shell to type in answers otherwise than a script's file does, with the reason.
var typedOtherwise = map[string]string{
	"f() { echo $FUNCNAME ${FUNCNAME[1]}; g; }; g() { echo ${FUNCNAME[0]} ${FUNCNAME[1]}; }; f":                                                            "no file is around what is typed, which bash calls main",
	"f() { trap 'echo leaving' RETURN; echo in; }; f; trap - RETURN; f() { echo $BASH_LINENO; caller; caller 0; }; f":                                      "the same",
	"alias hi='echo aliased'; hi 2>/dev/null; echo $?; shopt -s expand_aliases; alias ll='ls -1'\nll b.txt; alias ll; unalias ll; ll 2>/dev/null; echo $?": "aliases are on where a person types",
	"set -v; echo shown\necho again; set +v\necho not":                                                                                                     "the person sees the line that they typed",
	"echo $-; set -eu; echo $-; set -f +e; echo $-; bash -c 'echo $-'; set - x y; echo $1 $#; set -- -a; echo $1":                                          "$- says that a person types",
	"[[ a =~ ( ]]; echo x": "a mistake is said in one line",
	"missing-command 2> /dev/null; echo $?; missing-command > /tmp/o 2>&1; cat /tmp/o; ./a.txt 2> /dev/null; echo $?": "what is said into a file names no line either",
	"exec 2> /tmp/err; ls missing.txt; echo x >&2; missing-command; exec 2>&1; cat /tmp/err":                          "the same",
	"echo first\n)\necho third": "a mistake ends what was typed and not the shell",
}

// What a case leaves behind, by whoever runs it.
func leftBy(t *testing.T, run func(files bash.Files) *Answer) *Answer {
	t.Helper()
	files, err := Tree(t.Context(), casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	before, err := Snapshot(t.Context(), files, "/evs", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer := run(files)
	if err := Unlock(t.Context(), files, "/tmp"); err != nil {
		t.Fatal(err)
	}
	after, err := Snapshot(t.Context(), files, "/evs", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer.Changes = Changes(before, after)
	return answer
}

// What a person types does as the same lines do in a script: it prints and changes the same, says the same and ends the
// same. What differs is what a shell to type in does otherwise.
func TestWhatIsTypedDoesAsAScriptDoes(t *testing.T) {
	family := func() *Family {
		for _, one := range testFamilies(t) {
			if filepath.Base(one.Path) == "language.txt" {
				return one
			}
		}
		return nil
	}()
	for _, one := range family.Cases {
		script := leftBy(t, func(files bash.Files) *Answer { return runFile(t, files, one.Script) })
		typed := leftBy(t, func(files bash.Files) *Answer { return typeScript(t, files, one.Script) })
		if difference := Difference(script, typed); (difference != "") != (typedOtherwise[one.Script] != "") {
			t.Errorf("%s, %s\n%s\n%s", one.Command, one.Class, one.Script, difference)
		}
	}
}
