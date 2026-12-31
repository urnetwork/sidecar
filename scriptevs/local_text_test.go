package scriptevs

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Every Unix command that the local text names (sidecar's skill_standing_local.md) is one that the shell has, and the ones
// it says aren't there aren't.
func TestLocalTextNamesOnlyCommandsOfTheShell(t *testing.T) {
	text := sidecar.SkillStandingLocalText()
	has := func(name string) bool {
		t.Helper()
		end, err := shell{}.RunScript(t.Context(), &sidecar.HarnessScript{Text: "command -v " + name, CommandNames: []string{"git", "mail"}, Now: time.Now,
			Timeout: time.Minute, OutputByteCount: 1024,
			Files: func(context.Context, string, any, any) error { return nil },
			Command: func(context.Context, []string, *string) (*sidecar.HarnessScriptAnswer, error) {
				return &sidecar.HarnessScriptAnswer{}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return end.Status == 0
	}
	missing := map[string]bool{}
	for line := range strings.Lines(text) {
		if _, list, ok := strings.Cut(line, "there is no "); ok {
			sentence, _, _ := strings.Cut(list, ".")
			for _, span := range regexp.MustCompile("`([a-z0-9]+)`").FindAllStringSubmatch(sentence, -1) {
				missing[span[1]] = true
			}
		}
	}
	// tools, and what they take and answer, which sidecar's own test holds to the tools
	others := []string{"ur", "edit", "after", "before", "url", "goal", "done", "deadline", "estimate"}
	count := 0
	for _, span := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(text, -1) {
		name, _, _ := strings.Cut(span[1], " ")
		if !regexp.MustCompile(`^[a-z][a-z0-9]*$`).MatchString(name) || slices.Contains(others, name) {
			continue
		}
		count += 1
		if has(name) == missing[name] {
			t.Errorf("%s: there %v, and the text says missing %v", name, has(name), missing[name])
		}
	}
	if count < 10 || len(missing) == 0 {
		t.Errorf("%d commands, and %d that are missing", count, len(missing))
	}
}
