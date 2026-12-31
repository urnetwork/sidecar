package bash

import (
	"strings"
	"testing"
	"time"
)

// SHL-14. A loop such as for ((i=0; i<9; i++)) ended at the first turn whose last command failed, as [ … ] && … does, so a
// script did its work for the first of many files and said nothing of the rest. What each prints is what bash 5.2 prints.
func TestALoopOfSumsGoesOnAfterATurnThatFails(t *testing.T) {
	for _, one := range []struct {
		script, stdout string
	}{
		{script: `for ((i=0;i<4;i++)); do [ $i = 2 ] && echo two; done; echo end $?`, stdout: "two\nend 1\n"},
		{script: `for ((i=0;i<3;i++)); do echo $?; false; done; echo end $?`, stdout: "0\n1\n1\nend 1\n"},
		{script: `for ((i=0;;i++)); do echo $?; [ $i -gt 2 ] && break; false; done; echo end $?`, stdout: "0\n1\n1\n1\nend 0\n"},
		{script: `for ((;;)); do echo $?; ((i++)); [ $i -gt 2 ] && break; false; done; echo end $?`, stdout: "0\n1\n1\nend 0\n"},
		{script: `for ((;i<2;)); do echo $?; ((i++)); false; done; echo end $?`, stdout: "0\n1\nend 1\n"},
		{script: `for ((i=0;i<3;i++)); do (exit 7); done; echo end $?`, stdout: "end 7\n"},
		{script: `for ((i=0;i<3;i++)); do false; continue; done; echo end $?`, stdout: "end 0\n"},
		{script: `false; for ((i=0;i<0;i++)); do echo no; done; echo end $?`, stdout: "end 0\n"},
		{script: `for ((i=0;i<2;i++)); do for ((j=0;j<2;j++)); do echo $i$j $?; (exit 3); done; echo $?; (exit 4); done; echo end $?`,
			stdout: "00 0\n01 3\n3\n10 4\n11 3\n3\nend 4\n"},
		{script: `f() { for ((i=0;i<3;i++)); do [ $i = 1 ] && return 5; false; done; }; f; echo end $?`, stdout: "end 5\n"},
		{script: `for ((i=0;i<2;i++)) { echo $i; false; }; echo end $?`, stdout: "0\n1\nend 1\n"},
		{script: `if for ((i=0;i<2;i++)); do false; done; then echo yes; else echo no; fi`, stdout: "no\n"},
		{script: `trap 'echo caught $?' ERR; for ((i=0;i<2;i++)); do false; done; echo end $?`, stdout: "caught 1\ncaught 1\nend 1\n"},
		{script: `set -e; for ((i=0;i<3;i++)); do echo $i; false; done; echo end`, stdout: "0\n"},
		// as the other loops have it
		{script: `i=0; while ((i<2)); do echo $?; ((i++)); false; done; echo end $?`, stdout: "0\n0\nend 1\n"},
		{script: `for i in 0 1; do echo $?; false; done; echo end $?`, stdout: "0\n1\nend 1\n"},
	} {
		stdout := &strings.Builder{}
		_, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Stdout: stdout, Stderr: stdout}, one.script)
		if err != nil || stdout.String() != one.stdout {
			t.Errorf("%s: printed %q and ended with %v, want %q", one.script, stdout, err, one.stdout)
		}
	}
}
