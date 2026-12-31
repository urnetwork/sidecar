package session

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A scenario measures nothing where a text that ur ships gives its names or its numbers away: an example of ur calc had the
// three payments of one of them and their very sum. So no text and no comment that ships has a name that a scenario's answer is
// held to, a sum of money in it, the name of one of its files, or a place in one of its repositories.
func TestShippedTextsKnowNoScenario(t *testing.T) {
	names, err := filepath.Glob("improve/*.txt")
	if err != nil || len(names) == 0 {
		t.Fatalf("no scenarios: %v", err)
	}
	money, name, file := regexp.MustCompile(`\b\d+\.\d\d\b`), regexp.MustCompile(`\p{Lu}\p{Ll}{2,}`), regexp.MustCompile(`(?m)^-- before(?:@\d)? (\S+) --$`)
	words, known := regexp.MustCompile(`§?[\pL\pN][\pL\pN._-]*[\pL\pN]`), map[string]string{}
	place, repositories := regexp.MustCompile(`/evs/([\pL\pN_-]+)`), map[string]string{}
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
			repository, _, _ := strings.Cut(found[1], "/")
			repositories[repository] = scenario
		}
	}
	shipped := []string{"../../skill_standing_local.md", "../../mcp/tools_evs.go"}
	for _, sources := range []string{"*.go", "calc/*.go", "urbash/*.go", "bash/*.go", "scriptevs/*.go", "ownline/*.go", "mcp/*.go", "cli/*.go"} {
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
		// what our own files are called: a member's settings, and those of a container
		text := strings.ReplaceAll(string(content), "harness/config.json", "")
		if filepath.Base(source) == "enclave_container_runtime.go" {
			text = strings.ReplaceAll(text, "config.json", "")
		}
		if !strings.HasPrefix(source, "../../cli/") {
			// what cli says of places is for a person at a terminal
			for _, found := range place.FindAllStringSubmatch(text, -1) {
				if scenario := repositories[found[1]]; scenario != "" {
					t.Errorf("%s has %q of %s", source, found[0], scenario)
				}
			}
		}
		for _, word := range words.FindAllString(text, -1) {
			// a section of the design is written as a sum of money is
			if scenario := known[word]; scenario != "" {
				t.Errorf("%s has %q of %s", source, word, scenario)
			}
		}
	}
}
