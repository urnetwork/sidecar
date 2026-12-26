package publicsuffix

import (
	"bytes"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/mjl-/mox/mlog"
)

var writeICANNRules = flag.Bool("write", false, "make icann_rules.txt from public_suffix_list.txt")

// What ParseList reads of the public suffix list: the lines before its first section, which name the license and the
// list's version, and the ICANN domains' rules between their markers. The comments and the private domains are three
// quarters of the list.
func icannRules(list string) (string, bool) {
	const beginMarker, endMarker = "// ===BEGIN ICANN DOMAINS===\n", "// ===END ICANN DOMAINS===\n"
	before, rest, begins := strings.Cut(list, beginMarker)
	section, _, ends := strings.Cut(rest, endMarker)
	rules := strings.Builder{}
	rules.WriteString(before + "// Here are only the rules of the ICANN domains, made by icann_test.go from public_suffix_list.txt beside this file.\n\n" + beginMarker)
	for line := range strings.Lines(section) {
		if rule := strings.TrimSpace(line); rule != "" && !strings.HasPrefix(rule, "//") {
			rules.WriteString(rule + "\n")
		}
	}
	return rules.String() + endMarker, begins && ends
}

// The list that is embedded is made from the whole one, and ParseList reads the same rules in both.
func TestICANNRules(t *testing.T) {
	list, err := os.ReadFile("public_suffix_list.txt")
	if err != nil {
		t.Fatal(err)
	}
	rules, ok := icannRules(string(list))
	if !ok {
		t.Fatal("the list has no ICANN domains between two markers")
	}
	if *writeICANNRules {
		if err := os.WriteFile("icann_rules.txt", []byte(rules), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if rules != string(publicsuffixData) {
		t.Error("icann_rules.txt isn't made from this public_suffix_list.txt: go generate makes it")
	}
	log := mlog.New("publicsuffix", nil)
	whole, err := ParseList(log.Logger, bytes.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := ParseList(log.Logger, strings.NewReader(rules))
	if err != nil {
		t.Fatal(err)
	}
	if len(whole.includes) < 1000 || len(whole.excludes) == 0 || !reflect.DeepEqual(whole, embedded) {
		t.Errorf("the embedded list has other rules than the whole one: %d and %d top level domains", len(embedded.includes), len(whole.includes))
	}
}
