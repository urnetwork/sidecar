package bash

import (
	"slices"
	"testing"
)

// Two tables were added up with NR>1, which leaves out the first header alone, and the second one stood among the sums as a row
// of its own with the sum 0. That was told of the table and never of NR, so the same program ran again and again. It is said of
// each command that counts on from file to file, and the output stays what the real one prints.
func TestAHeaderThatACountOfLinesTakesForARowIsTold(t *testing.T) {
	const sums = `{s[$1]+=$2} END{for (n in s) print n","s[n]}`
	const files, pipe = " counts on from file to file, so ", " counts all that comes through a pipe as one file, so "
	const each, byName = ", which counts in each file by itself", "Give awk the files by name, and write "
	for _, one := range []struct{ script, stdout, hint string }{
		{script: `awk -F, 'NR>1` + sums + `' a.csv b.csv | sort`, stdout: "oak,5\npine,5\nwood,0\n", hint: "awk's NR" + files + "NR>1 takes the header of /shed/b.csv for a row. Write FNR>1" + each},
		{script: `awk -F, 'NR == 1 {next} ` + sums + `' a.csv b.csv | sort`, stdout: "oak,5\npine,5\nwood,0\n", hint: "awk's NR" + files + "NR==1 takes the header of /shed/b.csv for a row. Write FNR==1" + each},
		{script: `awk -F, '1<NR {print $1}' a.csv b.csv b.csv`, stdout: "oak\npine\nwood\noak\nwood\noak\n", hint: "awk's NR" + files + "1<NR takes the header of /shed/b.csv and of another file for a row. Write 1<FNR" + each},
		{script: `awk -F, 'NR>=2 {print $1}' a.csv b.csv b.csv b.csv | tail -1`, stdout: "oak\n", hint: "awk's NR" + files + "NR>=2 takes the header of /shed/b.csv and of 2 other files for a row. Write FNR>=2" + each},
		{script: `cat a.csv b.csv | awk -F, 'NR>1 {print $1}'`, stdout: "oak\npine\nwood\noak\n", hint: "awk's NR" + pipe + "NR>1 takes line 4, which is the header once more, for a row. " + byName + "FNR>1"},
		{script: `sed 1d a.csv b.csv`, stdout: "oak,2\npine,5\nwood,sum\noak,3\n", hint: "sed" + files + "1d leaves the header of /shed/b.csv in. With -s it counts in each file by itself"},
		{script: `cat a.csv b.csv | sed -n '2,$p'`, stdout: "oak,2\npine,5\nwood,sum\noak,3\n", hint: "sed" + pipe + "2,$p leaves line 4, which is the header once more, in. Give sed the files by name, with -s"},
		{script: `cat a.csv b.csv | tail -n +2`, stdout: "oak,2\npine,5\nwood,sum\noak,3\n", hint: "tail" + pipe + "-n +2 leaves line 4, which is the header once more, in. Give tail the files by name, with -q"},

		// each file by itself, one file, a test of another line, and an output that is told of nobody's header
		{script: `awk -F, 'FNR>1 {print $1}' a.csv b.csv`, stdout: "oak\npine\noak\n"},
		{script: `awk -F, 'NR==1 {print} FNR>1' a.csv b.csv`, stdout: "wood,sum\noak,2\npine,5\noak,3\n"},
		{script: `awk -F, 'NR>1 {print $1}' a.csv`, stdout: "oak\npine\n"},
		{script: `awk 'NR>3' a.csv b.csv`, stdout: "wood,sum\noak,3\n"},
		{script: `awk '{print "NR>1"}' b.csv b.csv | uniq`, stdout: "NR>1\n"},
		{script: `sed -s 1d a.csv b.csv`, stdout: "oak,2\npine,5\noak,3\n"},
		{script: `cat a.csv b.csv | tail -n +3; cat a.csv b.csv | tail -c +12`, stdout: "pine,5\nwood,sum\noak,3\nk,2\npine,5\nwood,sum\noak,3\n"},
		{script: `tail -q -n +2 a.csv b.csv`, stdout: "oak,2\npine,5\noak,3\n"},
		// files with other first lines, and a pipe whose lines are no table's or have a number
		{script: `awk 'NR>1' a.csv c.csv`, stdout: "oak,2\npine,5\nname,sum\nelm,1\n"},
		{script: `printf 'up\ndown\nup\n' | awk 'NR>1'`, stdout: "down\nup\n"},
		{script: `printf 'oak,2\nelm,1\noak,2\n' | sed 1d`, stdout: "elm,1\noak,2\n"},
	} {
		want := []string{}
		if one.hint != "" {
			want = append(want, one.hint)
		}
		watch := &testHintWatch{}
		stdout, stderr, status := testWatched(t, "rm -r a.md old; printf 'wood,sum\\noak,2\\npine,5\\n' > a.csv; printf 'wood,sum\\noak,3\\n' > b.csv; printf 'name,sum\\nelm,1\\n' > c.csv; "+one.script, watch)
		if stdout != one.stdout || stderr != "" || status != 0 || !slices.Equal(watch.hints, want) {
			t.Errorf("%s: exit %d, printed %q, %q, hinted\n%q\nwant\n%q", one.script, status, stdout, stderr, watch.hints, want)
		}
	}
}
