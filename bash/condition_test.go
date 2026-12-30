package bash

import (
	"testing"
)

// As bash 5.2 answers. [[ ]] panicked on such a word, and [ ] complained of it as of a number that is compared.
func TestAWordThatIsNoNumberIsNoTerminal(t *testing.T) {
	for _, one := range []struct {
		script string
		stderr string
		status int
	}{
		{script: "[[ -t a ]]", status: 1},
		{script: "[[ -t '' ]]", status: 1},
		{script: "[[ ! -t a ]]"},
		{script: "[ -t a ]", status: 1},
		{script: "test -t 99999999999999999999", status: 1},
		{script: "/usr/bin/test -t a", stderr: "test: invalid integer 'a'\n", status: 2},
	} {
		stdout, stderr, status := corpusRun(t, corpusFiles(t), one.script)
		if stdout != "" || stderr != one.stderr || status != one.status {
			t.Errorf("%s\ngot  %q %q %d\nwant %q %d", one.script, stdout, stderr, status, one.stderr, one.status)
		}
	}
}
