package cli

import (
	"regexp"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Every command that the standing text names is one there is, by the words it gives.
func TestStandingTextNamesOnlyRealCommands(t *testing.T) {
	text := sidecar.SkillStandingText()
	named := 0
	for _, span := range regexp.MustCompile("`ur ([^`]+)`").FindAllStringSubmatch(text, -1) {
		words := strings.Fields(span[1])
		command := urCommands[words[0]]
		if strings.HasPrefix(words[0], "<") {
			continue
		}
		if command == nil {
			t.Errorf("there is no ur %s", words[0])
			continue
		}
		named += 1
		if 1 < len(words) && regexp.MustCompile(`^[a-z][a-z-]*$`).MatchString(words[1]) && !strings.Contains(command.usage, words[1]) {
			t.Errorf("ur %s has no %s", words[0], words[1])
		}
	}
	if named < 15 || 5000 < len(text) {
		t.Errorf("%d commands in %d bytes", named, len(text))
	}
}
