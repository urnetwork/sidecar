package session

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A scenario measures nothing where a text that ur ships gives its names or its numbers away: an example of ur calc had the
// three payments of one of them and their very sum. So no shipped text of what a script reaches has a name that a scenario's
// answer is held to, a sum of money in it, or the name of one of its files.
func TestShippedTextsKnowNoScenario(t *testing.T) {
	names, err := filepath.Glob("improve/*.txt")
	if err != nil || len(names) == 0 {
		t.Fatalf("no scenarios: %v", err)
	}
	money, name, file := regexp.MustCompile(`\b\d+\.\d\d\b`), regexp.MustCompile(`\p{Lu}\p{Ll}{2,}`), regexp.MustCompile(`(?m)^-- before(?:@\d)? (\S+) --$`)
	words, known := regexp.MustCompile(`§?[\pL\pN][\pL\pN._-]*[\pL\pN]`), map[string]string{}
	for _, scenario := range names {
		content, err := os.ReadFile(scenario)
		if err != nil {
			t.Fatal(err)
		}
		for _, sum := range money.FindAllString(string(content), -1) {
			known[sum] = scenario
		}
		for line := range strings.SplitSeq(string(content), "\n") {
			if strings.HasPrefix(line, "says") {
				for _, word := range name.FindAllString(line, -1) {
					known[word] = scenario
				}
			}
		}
		for _, found := range file.FindAllStringSubmatch(string(content), -1) {
			if base := filepath.Base(found[1]); base != "README.md" {
				known[base] = scenario
			}
		}
	}
	shipped := []string{"../../skill_standing_local.md", "../../mcp/tools_evs.go"}
	// every answer of the Harness's own is made in one of its files at the root
	for _, sources := range []string{"harness_*.go", "calc/*.go", "urbash/*.go", "bash/*.go", "scriptevs/*.go"} {
		names, err := filepath.Glob("../../" + sources)
		if err != nil || len(names) == 0 {
			t.Fatalf("no sources %s: %v", sources, err)
		}
		shipped = append(shipped, names...)
	}
	for _, source := range shipped {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		content, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range words.FindAllString(string(content), -1) {
			// a section of the design is written as a sum of money is
			if scenario := known[word]; scenario != "" {
				t.Errorf("%s has %q of %s", source, word, scenario)
			}
		}
	}
}
