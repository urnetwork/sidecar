//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

const (
	calcTableCrates = "day,picker,crates,sort\n2031-09-04,Odile,12.50,plum\n2031-09-04,Bram,7.25,plum\n2031-09-11,Odile,3.10,quince\n2031-09-12,Bram,9.00,pear\n"
	calcTableSums   = "picker,sum\nBram,16.25\nOdile,15.60\n"
	calcTableAsked  = "Add up the crates of each picker for me and put that into sums.csv beside them, with the columns picker and sum."
	calcTableCall   = "ur calc 'sum(crates)' /evs/orchard/autumn/crates.csv --by picker --as sum"
	calcTablePiped  = "cat /evs/orchard/autumn/crates.csv | ur calc 'sum(crates)' --by picker --as sum"
	calcTableWrites = calcTableCall + " > /evs/orchard/autumn/sums.csv"
	calcTableLine   = "[sidecar] This table is in no file yet. "
	calcTableHow    = "If your person wants it in one: the same command, with > and the file's path at its end"
	calcTableSorted = "sort -t, -k2,2 /evs/orchard/autumn/crates.csv > /evs/orchard/autumn/sums.csv"
)

// The lines of an answer on a table that stands in no file.
func calcTableLines(answer string) string {
	lines := []string{}
	for line := range strings.Lines(answer) {
		if line, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), calcTableLine); ok {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// A small model had the right table on its screen and wrote the rows that it was made of into the person's file: nothing said
// how the table itself gets there. Its answer ends with the call that writes it, and that call writes it to the byte. Where the
// file isn't known, or was the person's own before, no file is named.
func TestATableOfCalcComesWithTheCallThatSavesIt(t *testing.T) {
	const into = "To write it into /evs/orchard/autumn/sums.csv: "
	for name, trial := range map[string]struct {
		files  map[string]string
		asked  string
		before []string
		script string
		// The line of the last answer, and the call in it, "" for none.
		want, call string
		file       string
	}{
		"by its file":                {script: calcTableCall, want: into + calcTableWrites, call: calcTableWrites},
		"from where it is":           {script: "cd /evs/orchard/autumn && ur calc 'sum(crates)' crates.csv --by picker --as sum", want: into + calcTableWrites, call: calcTableWrites},
		"behind another word":        {script: "calc 'sum(crates)' from evs/orchard/autumn/crates.csv --by=picker --as sum", want: into + "ur calc 'sum(crates)' from /evs/orchard/autumn/crates.csv --by=picker --as sum > /evs/orchard/autumn/sums.csv", call: "ur calc 'sum(crates)' from /evs/orchard/autumn/crates.csv --by=picker --as sum > /evs/orchard/autumn/sums.csv"},
		"among others":               {script: "head -1 /evs/orchard/autumn/crates.csv\n" + calcTableCall + "\necho so", want: into + calcTableWrites, call: calcTableWrites},
		"once more":                  {before: []string{calcTableCall}, script: calcTableCall},
		"after the wrong rows":       {before: []string{calcTableSorted}, script: calcTableCall, want: into + calcTableWrites, call: calcTableWrites},
		"saved at once":              {script: calcTableWrites},
		"saved and shown":            {script: calcTableCall + " | tee /evs/orchard/autumn/sums.csv"},
		"saved before":               {before: []string{calcTableWrites}, script: calcTableCall},
		"a number":                   {script: "ur calc 'sum(crates)' /evs/orchard/autumn/crates.csv"},
		"sorted on the way":          {script: calcTableCall + " | sort -r"},
		"piped in":                   {script: calcTablePiped, want: into + calcTablePiped + " > /evs/orchard/autumn/sums.csv", call: calcTablePiped + " > /evs/orchard/autumn/sums.csv"},
		"piped in among others":      {script: "echo so; " + calcTablePiped, want: calcTableHow},
		"a path in their words":      {asked: "The sums of each picker, please, in /evs/orchard/sums.csv", script: calcTableCall, want: "To write it into /evs/orchard/sums.csv: " + calcTableCall + " > /evs/orchard/sums.csv", call: calcTableCall + " > /evs/orchard/sums.csv", file: "sums.csv"},
		"no file in their words":     {asked: "Who picked the most?", script: calcTableCall, want: calcTableHow},
		"the source in their words":  {asked: "Who picked the most in crates.csv?", script: calcTableCall, want: calcTableHow},
		"a source that wasn't there": {asked: "Add up each picker in harvest.csv.", before: []string{"cat /evs/orchard/autumn/harvest.csv"}, script: calcTableCall, want: calcTableHow},
		"two files in their words":   {asked: "The sums go into sums.csv, and the days into days.csv.", script: calcTableCall, want: calcTableHow},
		"another folder":             {asked: calcTableAsked + " They belong into the spring folder.", script: calcTableCall, want: calcTableHow},
		"their own file before":      {files: map[string]string{"autumn/sums.csv": "picker,sum\nBram,1\n"}, script: calcTableCall, want: calcTableHow},
		"a word that isn't there":    {script: "how=sum; ur calc \"$how(crates)\" /evs/orchard/autumn/crates.csv --by picker --as sum", want: calcTableHow},
		"a right file of its own":    {before: []string{"printf 'picker,days\\nBram,2\\n' > /evs/orchard/autumn/sums.csv"}, script: calcTableCall, want: calcTableHow},
	} {
		files := map[string]string{"autumn/crates.csv": calcTableCrates, "spring/crates.csv": "day,picker,crates,sort\n2031-04-02,Bram,1.00,rhubarb\n"}
		for name, text := range trial.files {
			files[name] = text
		}
		asked, file := trial.asked, trial.file
		if asked == "" {
			asked = calcTableAsked
		}
		if file == "" {
			file = "autumn/sums.csv"
		}
		world := sidecar.NewCalcTableWorldForTest(t, files)
		answers, _ := world.Run(asked, "Done.", append(slices.Clone(trial.before), trial.script)...)
		answer := answers[len(answers)-1]
		if got := calcTableLines(answer); got != trial.want {
			t.Errorf("%s: got\n%s\nwant\n%s\nin\n%s", name, got, trial.want, answer)
		}
		if trial.want != "" && !strings.HasSuffix(answer, trial.want) {
			t.Errorf("%s: it isn't the end of\n%s", name, answer)
		}
		if name == "by its file" && !strings.HasPrefix(answer, calcTableSums+"[sidecar] ") {
			t.Errorf("%s: calc's own output isn't first:\n%s", name, answer)
		}
		if trial.call == "" {
			continue
		}
		for range 2 {
			// a call that is offered may be run twice
			world.Run("Go on.", "Done.", trial.call)
			if text, _ := world.File(file); text != calcTableSums {
				t.Errorf("%s: %s leaves %q", name, trial.call, text)
			}
		}
	}
}

// The look before the end told only that a line was a header too many, and the model wrote to its person that the sums
// couldn't be put into the file. It names the call that does it. A file that has the table, in whatever spelling of its
// numbers, and one of another making are left alone.
func TestTheEndNamesTheCallThatSavesATable(t *testing.T) {
	const (
		file  = "/evs/orchard/autumn/sums.csv"
		table = "the table that ur calc made at turn 1"
		made  = "ur calc made a table at turn 1"
		there = ". To write that table there: " + calcTableWrites
	)
	for name, trial := range map[string]struct {
		asked   string
		scripts []string
		want    string
	}{
		"the rows in its place": {scripts: []string{calcTableCall, calcTableSorted}, want: "- " + file + " holds rows that were read, and not " + table + there},
		"rows without a header": {scripts: []string{calcTableCall, "tail -n +2 /evs/orchard/autumn/crates.csv > " + file}, want: "- " + file + " holds rows that were read, and not " + table + there},
		"nothing in its place":  {scripts: []string{calcTableCall}, want: "- " + file + " isn't there. " + made + there},
		"an empty file":         {scripts: []string{calcTableCall, ": > " + file}, want: "- " + file + " is empty. " + made + there},
		"a draft of it alone":   {scripts: []string{calcTableCall + " > /tmp/sums.csv"}, want: "- " + file + " isn't there. " + made + there},
		"other values": {scripts: []string{calcTableCall, "printf 'picker,sum\\nBram,16.25\\nOdile,3.10\\n' > " + file},
			want: "weighed:\n- " + file + " has other values than " + table + ". If that table is the one they want: " + calcTableWrites},
		"the one that they named": {scripts: []string{calcTableCall, "ur calc 'sum(crates)' /evs/orchard/autumn/crates.csv --by sort --as crates"}, want: "- " + file + " isn't there. " + made + there},
		"written and spoilt":      {scripts: []string{calcTableWrites, calcTableSorted}, want: "- " + file + " holds rows that were read, and not " + table + there},
		"written since":           {scripts: []string{calcTableCall, calcTableSorted, calcTableWrites}},
		"written by hand":         {scripts: []string{calcTableCall, "printf 'picker,sum\\nBram,16.25\\nOdile,15.6\\n' > " + file}},
		"with a column more":      {scripts: []string{calcTableCall, "printf 'picker,days,sum\\nBram,2,16.25\\nOdile,2,15.6\\n' > " + file}},
		"of another making":       {scripts: []string{calcTableCall, "printf 'picker,sum\\nWim,4\\n' > " + file}},
		"rows that they want":     {asked: "Put Odile's rows into sums.csv.", scripts: []string{calcTableCall, "grep -e Odile -e day /evs/orchard/autumn/crates.csv > " + file}},
		"no file in their words":  {asked: "Who picked the most?", scripts: []string{calcTableCall}},
	} {
		asked := trial.asked
		if asked == "" {
			asked = calcTableAsked
		}
		world := sidecar.NewCalcTableWorldForTest(t, map[string]string{"autumn/crates.csv": calcTableCrates})
		_, looks := world.Run(asked, "Done.", trial.scripts...)
		if got := strings.Join(looks, "\n\n"); got != trial.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, trial.want)
		}
		if !strings.HasSuffix(trial.want, calcTableWrites) {
			continue
		}
		world.Run("Go on.", "Done.", calcTableWrites)
		if text, _ := world.File("autumn/sums.csv"); text != calcTableSums {
			t.Errorf("%s: the call leaves %q", name, text)
		}
	}
}

// A run that wrote its result into its own folder and called that "the /tmp directory" ended without a word, since only
// /tmp/ and a name in one was looked for: its person got nothing. It is known by what the run wrote, and comes with the call
// that puts the file where they find it, where that place is known and the file is right. A run that only answered, and one
// that copied a file of theirs to look at, hear nothing.
func TestADraftThatThePersonNeverSeesIsToldAtTheEnd(t *testing.T) {
	const (
		read  = "cat /evs/orchard/autumn/crates.csv"
		alone = " stands only in your own folder, as "
		never = ". Your person never sees it, and nothing of theirs was changed. "
		where = "Put it under /evs where their words want it. If they leave the place open, choose one and say which"
		write = "printf 'picker,sum\\nBram,16.25\\nOdile,15.60\\n' > /tmp/sums.csv"
	)
	for name, trial := range map[string]struct {
		asked, last string
		// A folder of the agent's own that is a checkout.
		checkout string
		scripts  []string
		want     string
		// The call in it, and the file that it makes.
		call, file, text string
	}{
		"in the /tmp directory": {last: "The sums are in sums.csv, in the /tmp directory.", scripts: []string{read, write}, want: "- sums.csv" + alone + "/tmp/sums.csv" + never + "To put it where they find it: cp /tmp/sums.csv /evs/orchard/autumn/sums.csv",
			call: "cp /tmp/sums.csv /evs/orchard/autumn/sums.csv", file: "autumn/sums.csv", text: calcTableSums},
		"said by nobody but them": {last: "Done.", scripts: []string{read, write}, want: "- sums.csv" + alone + "/tmp/sums.csv" + never + "To put it where they find it: cp /tmp/sums.csv /evs/orchard/autumn/sums.csv",
			call: "cp /tmp/sums.csv /evs/orchard/autumn/sums.csv", file: "autumn/sums.csv", text: calcTableSums},
		"at a path of theirs": {asked: "Write /evs/orchard/letter.md to the pickers.", last: "It is written.", scripts: []string{"echo Dear pickers > /tmp/letter.md"}, want: "- letter.md" + alone + "/tmp/letter.md" + never + "To put it where they find it: cp /tmp/letter.md /evs/orchard/letter.md",
			call: "cp /tmp/letter.md /evs/orchard/letter.md", file: "letter.md", text: "Dear pickers\n"},
		"no place in their words":     {asked: "Write to the pickers.", last: "It is in **letter.md**.", scripts: []string{"echo Dear pickers > /tmp/letter.md"}, want: "- letter.md" + alone + "/tmp/letter.md" + never + where},
		"by its whole path":           {asked: "Write to the pickers.", last: "It is in `/tmp/letter.md`.", scripts: []string{"echo Dear pickers > /tmp/letter.md"}, want: "- letter.md" + alone + "/tmp/letter.md" + never + where},
		"an empty one":                {last: "Done.", scripts: []string{read, ": > /tmp/sums.csv"}, want: "- sums.csv" + alone + "/tmp/sums.csv" + never[:len(never)-1] + " It is empty"},
		"with a header too many":      {last: "Done.", scripts: []string{read, "printf 'picker,sum\\nBram,16.25\\npicker,sum\\nOdile,15.60\\n' > /tmp/sums.csv"}, want: "- sums.csv" + alone + "/tmp/sums.csv" + never + "Mend it first: line 3 of /tmp/sums.csv is its header once more, counted as a row"},
		"it only answered":            {asked: "How many crates were there?", last: "31.85 crates.", scripts: []string{"grep 2031 /evs/orchard/autumn/crates.csv > /tmp/hits.txt; wc -l < /tmp/hits.txt"}},
		"a copy to look at":           {asked: "How many crates are in crates.csv?", last: "31.85, by crates.csv.", scripts: []string{read, "cp /evs/orchard/autumn/crates.csv /tmp/crates.csv"}},
		"a checkout":                  {asked: "Start a table in sums.csv.", last: "It is in /tmp/tool/sums.csv.", checkout: "tool", scripts: []string{"echo a,b > /tmp/tool/sums.csv"}},
		"it got to them all the same": {last: "Done.", scripts: []string{read, write, "cp /tmp/sums.csv /evs/orchard/autumn/sums.csv"}},
	} {
		asked := trial.asked
		if asked == "" {
			asked = calcTableAsked
		}
		world := sidecar.NewCalcTableWorldForTest(t, map[string]string{"autumn/crates.csv": calcTableCrates})
		if trial.checkout != "" {
			world.Checkout(trial.checkout)
		}
		_, looks := world.Run(asked, trial.last, trial.scripts...)
		if got := strings.Join(looks, "\n\n"); got != trial.want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, trial.want)
		}
		if trial.call == "" {
			continue
		}
		world.Run("Go on.", "Done.", trial.call)
		if text, _ := world.File(trial.file); text != trial.text {
			t.Errorf("%s: %s leaves %q", name, trial.call, text)
		}
	}
}
