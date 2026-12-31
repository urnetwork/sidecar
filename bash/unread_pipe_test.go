package bash

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// SHL-14. A loop that echoes went on once nobody read its pipe any more, as while :; do echo x; done | head -3 has it, so the
// script ran until its time was over. A shell ends at such a write, with 141. Here the loop's condition is a command that
// says no after a number of turns that no pipe has room for: nothing waits for the time to pass. What each prints is what
// bash 5.2 prints for a loop without an end.
func TestAShellEndsWhereNobodyReadsItsPipe(t *testing.T) {
	const turnCount = 2000
	for _, one := range []struct {
		script, stdout, stderr string
		status                 int
	}{
		{script: `while turn; do echo $x; done | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `until ! turn; do echo $x; done | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `for ((;;)); do turn || break; echo $x; done | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `for i in {1..2000}; do turn; echo $x; done | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `select i in a; do while turn; do echo $x; done; break; done 2>/dev/null <<< 1 | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `f() { while turn; do echo $x; done; }; f | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `( while turn; do echo $x; done ) | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `{ while turn; do echo $x; done; echo no >&2; } | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `{ ( while turn; do echo $x; done ); echo after $? >&2; } | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 0 0\n", stderr: "after 141\n"},
		{script: `while turn; do printf '%s\n' $x; done | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `while turn; do declare -p x; done | head -1 | wc -l; echo end ${PIPESTATUS[@]}`, stdout: "1\nend 141 0 0\n"},
		{script: `while turn; do cd /$x; done 2>&1 | head -1 | wc -l; echo end ${PIPESTATUS[@]}`, stdout: "1\nend 141 0 0\n"},
		{script: `while turn; do echo $x >&2; done |& head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `while turn; do command echo $x || echo no >&2; done | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `while turn; do eval 'echo $x'; done | cat | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 141 0\n"},
		{script: `while turn; do echo $x; done | { read a; echo $a; }; echo end ${PIPESTATUS[@]}`, stdout: "x\nend 141 0\n"},
		{script: `while turn; do echo $x; done | head -2; echo end $?`, stdout: "x\nx\nend 0\n"},
		{script: `set -o pipefail; while turn; do echo $x; done | head -2; echo end $?`, stdout: "x\nx\nend 141\n"},
		{script: `set -eo pipefail; while turn; do echo $x; done | head -2; echo no`, stdout: "x\nx\n", status: StatusPipe},
		{script: `(trap 'echo bye $? >&2' EXIT; while turn; do echo $x; done) | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n", stderr: "bye 0\n"},
		// the redirection of the loop itself, whose shell is the script's
		{script: `while turn; do echo $x; done > >(head -2); echo no >&2`, stdout: "x\nx\n", status: StatusPipe},
		{script: `( while turn; do echo $x; done > >(head -2) ); echo end $? >&2`, stdout: "x\nx\n", stderr: "end 141\n"},
		{script: `exec > >(head -2); while turn; do echo $x; done; echo no >&2`, stdout: "x\nx\n", status: StatusPipe},
		// one that has a trap for PIPE hears of the write as of one that failed, and goes on
		{script: `( trap '' PIPE; while turn; do echo $x || break; done; echo after >&2 ) | head -1; echo end ${PIPESTATUS[@]}`, stdout: "x\nend 0 0\n", stderr: "bash: line 1: echo: write error: Broken pipe\nafter\n"},
		{script: `( trap 'echo got >&2' PIPE; while turn; do echo $x || break; done; echo after >&2 ) | head -1; echo end ${PIPESTATUS[@]}`, stdout: "x\nend 0 0\n", stderr: "bash: line 1: echo: write error: Broken pipe\ngot\nafter\n"},
		// programs end alone, and a shell that was ended otherwise tells its status too
		{script: `while turn; do echo $x; done | cat > /dev/null; echo end ${PIPESTATUS[@]}`, stdout: "end 0 0\n"},
		{script: `yes $x | head -2; echo end ${PIPESTATUS[@]}`, stdout: "x\nx\nend 141 0\n"},
		{script: `seq 100000 > /big; cat /big | head -1; echo end ${PIPESTATUS[@]}`, stdout: "1\nend 141 0\n"},
		{script: `for i in {1..200}; do env echo $x; done | head -1; echo end ${PIPESTATUS[@]}`, stdout: "x\nend 141 0\n"},
		{script: `{ for i in {1..200}; do env echo $x; done; echo last $? >&2; } | head -1; echo end ${PIPESTATUS[@]}`, stdout: "x\nend 0 0\n", stderr: "last 141\n"},
		{script: `{ exit 3; } | cat; echo end ${PIPESTATUS[@]}`, stdout: "end 3 0\n"},
	} {
		long, turns := strings.Repeat("x", 1000), atomic.Int64{}
		turn := func(context.Context, *Call) int { return map[bool]int{true: 0, false: 1}[turns.Add(1) <= turnCount] }
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Env: map[string]string{"x": long}, Commands: map[string]Command{"turn": turn}, Stdout: stdout, Stderr: stderr}, one.script)
		got := strings.ReplaceAll(stdout.String(), long, "x")
		if err != nil || got != one.stdout || stderr.String() != one.stderr || status != one.status {
			t.Errorf("%s: printed %q, said %q and ended with %d, %v after %d turns, want %q, %q and %d", one.script, got, stderr, status, err, turns.Load(), one.stdout, one.stderr, one.status)
		}
	}
}

// The shell of a person who types isn't left by it: only the command is over.
func TestSessionGoesOnAfterAPipeThatNobodyReads(t *testing.T) {
	session, terminal := newTestSession(t, nil)
	for _, one := range []struct {
		text   string
		status int
		isLeft bool
	}{
		{text: "x=$(printf 'x%.0s' {1..1000}); for i in {1..2000}; do echo $x; done > >(exit)\n", status: StatusPipe},
		{text: "for i in {1..2000}; do echo $x; done | head -1 > /dev/null; echo $? ${PIPESTATUS[@]}\n"},
		{text: "for i in {1..2000}; do echo $x; done | exit; exit 4\n", status: 4, isLeft: true},
	} {
		if status, left, err := session.Run(t.Context(), one.text); status != one.status || left != one.isLeft || err != nil {
			t.Errorf("%s: ended with %d, left %t, %v", one.text, status, left, err)
		}
	}
	if _, err := session.Close(t.Context()); err != nil || terminal.String() != "0 141 0\n" {
		t.Errorf("showed %q, %v", terminal.String(), err)
	}
}
