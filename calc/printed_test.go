package calc

import (
	"fmt"
	"io"
	"strings"
	"testing"
)

// Whoever runs calc could see only text on its standard output, and nobody could say how a table there is made again. It
// hears of each table, with the call by its files' own names, and of nothing that is none.
func TestATableThatWasWrittenIsTold(t *testing.T) {
	files := heldFiles{"/evs/a/fruit.csv": "who,crates\nBram,2\nOdile,3\n"}
	const sums = "who,all\nBram,2\nOdile,3\n"
	for _, one := range []struct {
		input string
		words []string
		want  string
	}{
		{words: []string{"sum(crates)", "/evs/a/fruit.csv", "--by", "who", "--as", "all"}, want: `["sum(crates)" "/evs/a/fruit.csv" "--by" "who" "--as" "all"] ["/evs/a/fruit.csv"] false ` + sums},
		{words: []string{"sum(crates)", "from", "/evs/a/fruit.csv", "--by=who", "--as=all"}, want: `["sum(crates)" "from" "/evs/a/fruit.csv" "--by=who" "--as=all"] ["/evs/a/fruit.csv"] false ` + sums},
		// a word that has more than the file's name in it can't be given again
		{words: []string{"sum(crates) from /evs/a/fruit.csv", "--by", "who", "--as", "all"}, want: `[] ["/evs/a/fruit.csv"] false ` + sums},
		{input: files["/evs/a/fruit.csv"], words: []string{"sum(crates)", "--by", "who", "--as", "all"}, want: `["sum(crates)" "--by" "who" "--as" "all"] [] true ` + sums},
		{words: []string{"sum(crates)", "/evs/a/fruit.csv"}},
		{words: []string{"sum(crates)", "/evs/a/fruit.csv", "--by", "who", "--json"}},
		{words: []string{"sum(crates)", "/evs/a/fruit.csv", "--by", "nobody"}},
	} {
		told := ""
		args := &Args{Words: one.words, Files: files, Stdout: io.Discard, Stderr: io.Discard, HasHeader: wordsOverNumbers, Printed: func(table *Printed) {
			told += fmt.Sprintf("%q %q %t %s", table.Words, table.Files, table.IsPiped, table.Text)
		}}
		if one.input != "" {
			args.Stdin = strings.NewReader(one.input)
		}
		Run(t.Context(), args)
		if told != one.want {
			t.Errorf("%q: told %s, want %s", one.words, told, one.want)
		}
	}
}

// A model asked for the file by an option twice, was told the options that there are, and reckoned the table by itself. The
// refusal has its own call as a shell writes the file, and that call is taken.
func TestAnOptionForTheFileIsAnsweredWithTheRedirect(t *testing.T) {
	files := heldFiles{"/evs/a/fruit.csv": "who,crates\nBram,2\nOdile,3\n"}
	const call = "ur calc 'sum(crates)' /evs/a/fruit.csv --by who"
	for _, one := range []struct {
		words []string
		want  string
	}{
		{[]string{"sum(crates)", "/evs/a/fruit.csv", "--by", "who", "--output", "all.csv"}, "ur calc: there is no option --output. To write it into that file: " + call + " > all.csv\n"},
		{[]string{"sum(crates)", "--out=/evs/a/all of it.csv", "/evs/a/fruit.csv", "--by", "who"}, "ur calc: there is no option --out. To write it into that file: " + call + " > '/evs/a/all of it.csv'\n"},
		{[]string{"sum(crates)", "/evs/a/fruit.csv", "--by", "who", "--output", "csv"}, "ur calc: there is no option --output. A table is written as CSV as it is. For a file, put > and its name at the end\n"},
		{[]string{"sum(crates)", "/evs/a/fruit.csv", "--output"}, "ur calc: --output wants a word after it\n"},
	} {
		if got := reckon("", files, one.words...); got.err != one.want || got.out != "" || got.status != 2 {
			t.Errorf("%q: %q %q %d, want %q", one.words, got.out, got.err, got.status, one.want)
		}
	}
	if got := reckon("", files, "sum(crates)", "/evs/a/fruit.csv", "--by", "who"); got.out != "who,sum(crates)\nBram,2\nOdile,3\n" || got.err != "" {
		t.Errorf("the call itself: %+v", got)
	}
}
