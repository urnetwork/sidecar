package bash

import (
	"strings"
	"testing"
	"time"
)

// SHL-14. exec > >(tee log) closed its pipe as it ended, so all that the script printed after it was lost, and what a >(…)
// said was cut off where the script was over before it. What each prints is what bash 5.2 prints.
func TestExecKeepsThePipeOfAProcessSubstitution(t *testing.T) {
	for _, one := range []struct {
		script, stdout, stderr string
		status                 int
	}{
		{script: `exec > >(cat); echo a; echo b; exit 3`, stdout: "a\nb\n", status: 3},
		{script: `exec > >(tee /log) 2>&1; echo a; ls /missing`, stdout: "a\nls: cannot access '/missing': No such file or directory\n", status: 2},
		{script: `exec 2> >(sed 's/^/err: /'); ls /missing`, stdout: "err: ls: cannot access '/missing': No such file or directory\n", status: 2},
		{script: `exec 3> >(cat); echo a >&3; echo b >&3`, stdout: "a\nb\n"},
		{script: `exec {to}> >(cat); echo a >&$to`, stdout: "a\n"},
		{script: `exec < <(echo a; echo b); read x; read y; echo $x $y`, stdout: "a b\n"},
		{script: `exec 3< <(echo a; echo b); read x <&3; read y <&3; echo $x $y`, stdout: "a b\n"},
		{script: `f() { exec > >(cat); echo a; }; f; echo b`, stdout: "a\nb\n"},
		{script: `trap 'echo bye' EXIT; exec > >(cat); echo a`, stdout: "a\nbye\n"},
		{script: `set -e; exec > >(cat); for x in a b; do [ $x = a ] && echo $x; done; echo end`, stdout: "a\nend\n"},
		// without exec it is there until the statement ends, and what it says comes all the same
		{script: `{ echo a; echo b; } > >(cat)`, stdout: "a\nb\n"},
		{script: `seq 3 | tee >(wc -l) > /dev/null`, stdout: "3\n"},
		{script: `while read x <&3; do echo $x; done 3< <(seq 3)`, stdout: "1\n2\n3\n"},
		{script: `{ echo a >&3; } 3> >(cat)`, stdout: "a\n"},
		{script: `bash -c 'exec > >(cat); echo a'`, stdout: "a\n"},
	} {
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Stdout: stdout, Stderr: stderr}, one.script)
		if err != nil || stdout.String() != one.stdout || stderr.String() != one.stderr || status != one.status {
			t.Errorf("%s: printed %q, said %q and ended with %d, %v, want %q, %q and %d", one.script, stdout, stderr, status, err, one.stdout, one.stderr, one.status)
		}
	}
}
