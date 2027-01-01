package bash

import (
	"testing"
)

// A trap of EXIT with an exit in it ran twice where an exit or set -e had brought it about: the shell takes no command after an
// exit, the one that takes the trap away among them, and the script's end found it there still. And an exit without a number ended
// the script with the status of the trap's last command, so a script that failed, and whose trap tidies up and exits, told its
// caller that all went well. Each case is as bash 5.2 answers it.
func TestATrapOfTheEndRunsOnceAndKeepsTheStatus(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		status int
	}{
		// once
		{script: "trap 'echo bye; exit 4' EXIT; exit 1", stdout: "bye\n", status: 4},
		{script: "trap 'echo bye; exit 4' EXIT; :", stdout: "bye\n", status: 4},
		{script: "trap 'echo bye; exit 4' EXIT; f() { exit 1; }; f", stdout: "bye\n", status: 4},
		{script: "(trap 'echo in; exit 4' EXIT; exit 1); echo $?", stdout: "in\n4\n"},
		{script: "trap 'echo bye; exit 4' EXIT; (trap 'echo in; exit 5' EXIT; exit 1); echo $?", stdout: "in\n5\nbye\n", status: 4},
		{script: "set -e; trap 'echo bye $?; exit 4' EXIT; false", stdout: "bye 1\n", status: 4},
		{script: "trap 'trap - EXIT; echo bye; exit 4' EXIT; exit 1", stdout: "bye\n", status: 4},
		{script: "trap 'trap \"echo two\" EXIT; echo one; exit 5' EXIT; exit 2", stdout: "one\n", status: 5},
		// with the status from before the trap
		{script: "trap 'echo bye $?; exit' EXIT; exit 3", stdout: "bye 3\n", status: 3},
		{script: "trap 'false; exit' EXIT; exit 3", status: 3},
		{script: "trap 'false; exit' EXIT; :"},
		{script: "set -e; trap 'echo bye; exit' EXIT; (exit 5)", stdout: "bye\n", status: 5},
		{script: "(trap 'true; exit' EXIT; exit 3); echo $?", stdout: "3\n"},
		{script: "trap 'f() { echo in; exit; }; f' EXIT; exit 3", stdout: "in\n", status: 3},
		{script: `trap 'eval "echo in; exit"' EXIT; exit 3`, stdout: "in\n", status: 3},
		{script: "trap 'echo bye; exit' EXIT; echo on; exit 0", stdout: "on\nbye\n"},
		// not where it has one, nor in another trap
		{script: "trap 'echo bye; exit $?' EXIT; exit 3", stdout: "bye\n"},
		{script: "trap 'echo err; exit' ERR; (exit 3); echo never", stdout: "err\n"},
	} {
		stdout, stderr, status := corpusRun(t, corpusFiles(t), one.script)
		if stdout != one.stdout || stderr != "" || status != one.status {
			t.Errorf("%s\ngot  %q %q %d\nwant %q \"\" %d", one.script, stdout, stderr, status, one.stdout, one.status)
		}
	}
}

// With set -e a command that failed in the trap of EXIT ended the trap after an exit, and then the whole trap ran a second time and
// went on after it. Each case is as bash 5.2 answers it.
func TestATrapOfTheEndRunsOnceWithSetE(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
	}{
		{script: "set -e; trap 'echo bye $?; (exit 3); echo never' EXIT; exit 0", stdout: "bye 0\n", status: 3},
		{script: "set -e; trap 'echo bye $?; (exit 3); echo never' EXIT; exit", stdout: "bye 0\n", status: 3},
		{script: "set -e; f() { false; echo never; }; trap 'echo bye; f; echo never' EXIT; exit 0", stdout: "bye\n", status: 1},
		{script: "set -e; trap 'echo bye; echo a | false; echo never' EXIT; exit 0", stdout: "bye\n", status: 1},
		{script: "trap 'set -e; echo bye; false; echo never' EXIT; exit 5", stdout: "bye\n", status: 1},
		// a word that can't be expanded is a failure only with set -e
		{script: "set -eu; trap 'echo bye; echo $nope; echo never' EXIT; exit 0", stdout: "bye\n", stderr: "bash: line 1: nope: unbound variable\n", status: 1},
		{script: "set -u; trap 'echo bye; echo $nope; echo never' EXIT; exit 5", stdout: "bye\n", stderr: "bash: line 1: nope: unbound variable\n", status: 5},
		// what is asked about, and a trap that says set +e, go on
		{script: "set -e; trap 'false || echo or; ! :; echo bye' EXIT; exit 3", stdout: "or\nbye\n", status: 3},
		{script: "set -e; trap 'set +e; false; echo bye' EXIT; exit 3", stdout: "bye\n", status: 3},
	} {
		stdout, stderr, status := corpusRun(t, corpusFiles(t), one.script)
		if stdout != one.stdout || stderr != one.stderr || status != one.status {
			t.Errorf("%s\ngot  %q %q %d\nwant %q %q %d", one.script, stdout, stderr, status, one.stdout, one.stderr, one.status)
		}
	}
}
