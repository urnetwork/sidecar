package bash

import (
	"slices"
	"testing"
)

type testHintWatch struct {
	testWatch
	hints []string
}

func (self *testHintWatch) Hint(text string) { self.hints = append(self.hints, text) }

// What a command took its words for is said to a watch where a writer hardly meant that, and what the command prints and
// saves stays what the real one does.
func TestHintsLeaveACommandAsItIs(t *testing.T) {
	const lost = ` puts in begins with the letter "n": right after `
	const leave = `, sed takes a backslash away, so \n is no line end there. Leave it out: the text gets a line of its own anyway`
	const digit = `it stood for the letter d here. Write [0-9]`
	for _, one := range []struct {
		script, stdout string
		hints          []string
	}{
		{script: `sed '1a \n- rope' a.md`, stdout: "a lamp\nn- rope\na ladder\n", hints: []string{"The text that sed's a" + lost + "a" + leave}},
		{script: `sed '1a \nrope' a.md`, stdout: "a lamp\nnrope\na ladder\n", hints: []string{"The text that sed's a" + lost + "a" + leave}},
		{script: `sed '1i\n# Rope' a.md`, stdout: "n# Rope\na lamp\na ladder\n", hints: []string{"The text that sed's i" + lost + "i" + leave}},
		{script: `sed '2c \n' a.md`, stdout: "a lamp\nn\n", hints: []string{"The text that sed's c" + lost + "c" + leave}},
		{script: `sed '1a \t- rope' a.md`, stdout: "a lamp\nt- rope\na ladder\n",
			hints: []string{`The text that sed's a puts in begins with the letter "t": right after a, sed takes a backslash away. For a tab there write \\t`}},
		{script: `sed '1a \\t- rope' a.md`, stdout: "a lamp\n\t- rope\na ladder\n"},
		{script: `sed '1a rope\ntar' a.md`, stdout: "a lamp\nrope\ntar\na ladder\n"},
		{script: `sed '1a\nets' a.md`, stdout: "a lamp\nnets\na ladder\n"},
		{script: "sed '1a\\\nnets' a.md", stdout: "a lamp\nnets\na ladder\n"},
		{script: `sed '1a nets' a.md`, stdout: "a lamp\nnets\na ladder\n"},

		{script: `grep -E '\d{3}' a.md`, hints: []string{`\d is a digit only with grep -P: ` + digit}},
		{script: `grep '[0-9]{2}' b.md`, hints: []string{"Without -E, grep looks for the { itself. With -E it is a count"}},
		{script: `grep -E '[0-9]{2}' b.md`, stdout: "12 lamps\n"},
		{script: `grep '[0-9]\{2\}' b.md`, stdout: "12 lamps\n"},
		{script: `grep -P '\d' b.md`, stdout: "12 lamps\n"},
		{script: `grep '\\d' b.md; grep -F '\d' b.md`},
		{script: `sed -n '/\d/p' b.md`, hints: []string{`\d is no digit in sed: ` + digit}},
		{script: `sed -n '/\d049/p' b.md`, stdout: "12 lamps\n"},
		{script: `find . -regex './\d[0-9].*'`, hints: []string{`\d is no digit in find: ` + digit}},
	} {
		watch := &testHintWatch{}
		stdout, stderr, _ := testWatched(t, "rm -r a.md old; printf 'a lamp\\na ladder\\n' > a.md; printf '12 lamps\\n' > b.md; "+one.script, watch)
		if stdout != one.stdout || stderr != "" || !slices.Equal(watch.hints, one.hints) {
			t.Errorf("%s: printed %q, %q, hinted %q", one.script, stdout, stderr, watch.hints)
		}
	}
}
