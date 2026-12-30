package bash

import (
	"testing"
)

// The word after -i is the suffix, as a Mac's sed has it, where GNU's sed could only fail with it. What GNU's can do with the
// words stays what it does (bash/testdata/compat/search.txt holds those cases against the real one).
func TestSedTakesTheSuffixOfAMac(t *testing.T) {
	const rest = "a rope\na ladder\n"
	const missing = ": No such file or directory\n"
	for _, one := range []struct{ script, stdout, stderr string }{
		{script: `sed -i '' '/lamp/d' a.md; cat a.md`, stdout: rest},
		{script: `sed -i "" -E '/(lamp)/d' a.md; cat a.md`, stdout: rest},
		{script: `sed -Ei '' '/(lamp)/d' a.md; cat a.md`, stdout: rest},
		{script: `sed --in-place '' '/lamp/d' a.md; cat a.md`, stdout: rest},
		{script: `sed -i '' -e '/lamp/d' a.md; cat a.md`, stdout: rest},
		{script: `sed '/lamp/d' -i '' a.md; cat a.md`, stdout: rest},
		{script: `sed -i .old '/lamp/d' a.md; cat a.md a.md.old`, stdout: rest + "a lamp\n" + rest},
		{script: `sed -i '' '/lamp/d' a.md; ls`, stdout: "a.md\n"},

		// a script or a file that GNU's sed has in them
		{script: `sed -i '' a.md; cat a.md`, stdout: "a lamp\n" + rest},
		{script: `cp a.md 1d; sed -i '' 1d a.md; cat a.md`, stdout: "a lamp\n" + rest},
		{script: `sed -i 1d 2d a.md; cat a.md`, stdout: rest, stderr: "sed: can't read 2d" + missing},
		{script: `sed -i '' '/lamp/d'`, stderr: "sed: can't read /lamp/d" + missing},
		{script: `sed -i '' '/lamp/' a.md; cat a.md`, stdout: "a lamp\n" + rest, stderr: "sed: can't read /lamp/" + missing},
		{script: `sed -i old/ 1d a.md; cat a.md`, stdout: "a lamp\n" + rest, stderr: "sed: -e expression #1, char 1: unknown command: `o'\n"},
	} {
		stdout, stderr, _ := testWatched(t, "rm -r a.md old; printf 'a lamp\\na rope\\na ladder\\n' > a.md; "+one.script, &testWatch{})
		if stdout != one.stdout || stderr != one.stderr {
			t.Errorf("%s: printed %q, %q", one.script, stdout, stderr)
		}
	}
}
