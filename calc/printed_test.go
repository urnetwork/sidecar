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
