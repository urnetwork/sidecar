package bash

import (
	"testing"
)

// Each of these made the interpreter panic, the last three where no guard of ours reaches and the whole process ends.
func TestAnOperatorOfMoreThanOneLetterIsABadSubstitution(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
	}{
		{script: "a=1; echo ${a@Q$a}; echo after", stderr: "bash: line 1: ${a@Q$a}: bad substitution\n", status: 127},
		{script: "a=1; echo \"${a@U\"b\"}\"; echo after", stderr: "bash: line 1: ${a@U\"b\"}: bad substitution\n", status: 127},
		{script: "a=(1 2); echo ${a[@]@k$(echo b)}; echo after", stderr: "bash: line 1: ${a[@]@k$(echo b)}: bad substitution\n", status: 127},
		{script: "a='echo ${b@A$b}'; eval \"$a\"; echo after", stderr: "bash: line 1: ${b@A$b}: bad substitution\n", status: 127},
		{script: "a=1; trap 'echo ${a@a$a}' EXIT; echo after", stdout: "after\n", stderr: "bash: line 1: ${a@a$a}: bad substitution\n", status: 1},
		{script: "touch begun; echo $((${a@a$a}))", stderr: "bash: line 1: this can't run here: ${a@a$a}: bad substitution\n", status: StatusUsage},
		{script: "touch begun; echo `echo ${a@a$a}`", stderr: "bash: line 1: this can't run here: ${a@a$a}: bad substitution\n", status: StatusUsage},
		{script: "cat <<E\n${a@a$a}\nE", stderr: "bash: line 2: this can't run here: ${a@a$a}: bad substitution\n", status: StatusUsage},
		{script: "a=1; echo ${a@a$a} | cat; echo after", stdout: "after\n", stderr: "bash: line 1: ${a@a$a}: bad substitution\n"},
		{script: "a=1; echo ${a@a$a} & wait; echo after", stdout: "after\n", stderr: "bash: line 1: ${a@a$a}: bad substitution\n"},
		{script: "a=1; cat <(echo ${a@a$a}); echo after", stdout: "after\n", stderr: "bash: line 1: ${a@a$a}: bad substitution\n"},
	} {
		files := corpusFiles(t)
		stdout, stderr, status := corpusRun(t, files, one.script)
		if stdout != one.stdout || stderr != one.stderr || status != one.status {
			t.Errorf("%s\ngot  %q %q %d\nwant %q %q %d", one.script, stdout, stderr, status, one.stdout, one.stderr, one.status)
		}
		if _, err := files.Stat(t.Context(), "/tmp/w/begun"); err == nil {
			t.Errorf("%s\nran its first command", one.script)
		}
	}
}
