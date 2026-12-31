package bash

import (
	"strings"
	"testing"
	"time"
)

// SHL-14. set -e ended a script at a for, while, if, case or { } whose last a && b failed, as for x in …; do [ … ] && …; done
// does at its last turn, and said nothing: what stood below it never ran. What each prints is what bash 5.2 prints.
func TestTheShellGoesOnAfterAFailureThatItLooksOver(t *testing.T) {
	for _, one := range []struct {
		script, stdout string
	}{
		{script: `for x in a b; do [ $x = a ] && true; done; echo end $?`, stdout: "end 1\n"},
		{script: `for x in 1 2 3; do echo $x $?; (exit $x) && true; done; echo end $?`, stdout: "1 0\n2 1\n3 2\nend 3\n"},
		{script: `for ((i=0;i<2;i++)); do echo $i; [ $i = 0 ] && true; done; echo end $?`, stdout: "0\n1\nend 1\n"},
		{script: `while [ "$n" != xx ]; do n=x$n; [ $n = x ] && echo $n; done; echo end $?`, stdout: "x\nend 1\n"},
		{script: `until [ "$n" = xx ]; do n=x$n; [ $n = x ] && echo $n; done; echo end $?`, stdout: "x\nend 1\n"},
		{script: `select x in a b; do [ $x = b ] && break; break; done <<< 1 2>/dev/null; echo end $?`, stdout: "end 0\n"},
		{script: `if true; then false && true; fi; echo end $?`, stdout: "end 1\n"},
		{script: `if false; then :; elif true; then false && true; fi; echo end $?`, stdout: "end 1\n"},
		{script: `if false; then :; else false && true; fi; echo end $?`, stdout: "end 1\n"},
		{script: `{ false && true; }; echo end $?`, stdout: "end 1\n"},
		{script: `{ ! true; }; echo end $?`, stdout: "end 1\n"},
		{script: `case a in a) false && true;; esac; echo end $?`, stdout: "end 1\n"},
		{script: `case a in a) false && true;& b) echo $?; false && true;; esac; echo end $?`, stdout: "1\nend 1\n"},
		{script: `time { false && true; } 2>/dev/null; echo end $?`, stdout: "end 1\n"},
		{script: `true && for x in a; do false && true; done; echo end $?`, stdout: "end 1\n"},
		{script: `{ for x in a; do if true; then false && true; fi; done; }; echo end $?`, stdout: "end 1\n"},
		{script: `for x in a; do false && true; done > /tmp/f; echo end $?`, stdout: "end 1\n"},
		{script: `for x in a b; do for y in c d; do [ $x$y = ac ] && echo $x$y; done; echo turn $?; done; echo end $?`, stdout: "ac\nturn 1\nturn 1\nend 0\n"},
		{script: `for x in a b; do { true && continue; }; echo no; done; echo end $?`, stdout: "end 0\n"},
		{script: "true; false && true\necho end $?", stdout: "end 1\n"},
		{script: "echo '{ false && true; }; echo in $?' > /tmp/s; . /tmp/s; echo end $?", stdout: "in 1\nend 0\n"},
		{script: `trap 'echo bye $?' EXIT; { false && true; }; echo mid; false; echo no`, stdout: "mid\nbye 1\n"},
		// a command ends the shell all the same, and a function's call, a subshell and a pipeline are commands
		{script: `for x in a b; do echo $x; false; echo no; done; echo no`, stdout: "a\n"},
		{script: `{ true && { false; echo no; }; }; echo no`, stdout: ""},
		{script: `f() { for x in a; do false && true; done; }; f; echo no`, stdout: ""},
		{script: `f() { for x in a; do false && true; done; echo in $?; }; f; echo end $?`, stdout: "in 1\nend 0\n"},
		{script: `( for x in a; do false && true; done ); echo no`, stdout: ""},
		{script: `true | { false && true; }; echo no`, stdout: ""},
		{script: `{ echo a; } < /missing; echo no`, stdout: ""},
		{script: `eval '{ false && true; }'; echo no`, stdout: ""},
		// where all that fails is looked over, it is so in a subshell too
		{script: `( false; echo in ) || echo or; echo end $?`, stdout: "in\nend 0\n"},
		{script: `if { false; echo in; } | cat; then echo yes; fi; echo end $?`, stdout: "in\nyes\nend 0\n"},
		{script: `while ( false; echo in; [ "$n" != x ] ); do n=x; done; echo end $?`, stdout: "in\nin\nend 0\n"},
		{script: `! { false; echo in; }; echo end $?`, stdout: "in\nend 1\n"},
		{script: `f() { false; echo in; }; ! f; echo end $?`, stdout: "in\nend 1\n"},
		{script: `! ( false; echo in ); echo end $?`, stdout: "in\nend 1\n"},
	} {
		if got := testShellOutput(t, "set -e; "+one.script); got != one.stdout {
			t.Errorf("%s: printed %q, want %q", one.script, got, one.stdout)
		}
	}
}

// SHL-14. The trap of ERR ran for such a failure too, which bash's doesn't.
func TestTheTrapOfErrorsIsSilentOnAFailureThatTheShellLooksOver(t *testing.T) {
	for _, one := range []struct {
		script, stdout string
	}{
		{script: `for x in a b; do [ $x = a ] && true; done; echo end $?`, stdout: "end 1\n"},
		{script: `if true; then false && true; fi; echo end $?`, stdout: "end 1\n"},
		{script: `n=; while [ "$n" != x ]; do n=x; false && true; done; echo end $?`, stdout: "end 1\n"},
		{script: `case a in a) false && true;; esac; echo end $?`, stdout: "end 1\n"},
		{script: `{ { false && true; }; false; }; echo end $?`, stdout: "err 1\nend 1\n"},
		{script: `for x in a b; do false; done; echo end $?`, stdout: "err 1\nerr 1\nend 1\n"},
		{script: `f() { false && true; }; f; echo end $?`, stdout: "err 1\nend 1\n"},
		{script: `( false && true ); echo end $?`, stdout: "err 1\nend 1\n"},
	} {
		if got := testShellOutput(t, "trap 'echo err $?' ERR; "+one.script); got != one.stdout {
			t.Errorf("%s: printed %q, want %q", one.script, got, one.stdout)
		}
	}
}

// What a script prints over files of its own, its errors among it.
func testShellOutput(t *testing.T, script string) string {
	t.Helper()
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	if _, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Stdout: stdout, Stderr: stderr}, "mkdir -p /tmp\n"+script); err != nil {
		t.Fatalf("%s: %s", script, err)
	}
	return stdout.String()
}
