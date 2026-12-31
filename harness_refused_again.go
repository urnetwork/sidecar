//go:build !ios_extension && !sidecar_http

// A refused call that comes again (DESIGN-COMPUTE §31.5). Whoever sends it a second time reads of its answer what stands
// nearest to the call, which is the call itself. So it isn't answered in full once more:
//
//	first   why nothing was changed, and each way on
//	second  one other way that works, and that it is refused as it was then (harness_repeat.go)
//	third   that way alone, and so each time after it
//
// Only for a refusal that has such a way. Any other says all of it each time: a repository that waits for the person, a
// deletion that is held and a right that is missing are no slip of the call's.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// How a refusal begins the way that does what the call would have done, and so loses what it was held for.
var harnessAllTheSame = regexp.MustCompile(`^(?:To|If you mean) [^:,]* all the same[:,]`)

// The way on that a change has which was refused for one of its lines, "" for a text of another kind: of the lines behind the
// one that says so, the first that loses nothing (harness_odd_change.go, harness_other_value.go, harness_edit_heading.go, harness_own_older_text.go).
func harnessWayIn(text string) string {
	lines := strings.Split(text, "\n")
	at := slices.IndexFunc(lines, func(line string) bool {
		return strings.HasPrefix(line, "Nothing was changed in ") || strings.Contains(line, " wasn't changed: line ")
	})
	for _, line := range lines[at+1:] {
		if at != -1 && !harnessAllTheSame.MatchString(line) {
			return line
		}
	}
	return ""
}

// Another way to what a refused call was to do, "" where none is known.
func harnessAnotherWay(toolCall *HarnessPiToolCall, err error) string {
	known, unfit := (*harnessRefusalWay)(nil), (*harnessEditRefusal)(nil)
	switch {
	case errors.As(err, &known):
		return known.way
	case errors.Is(err, errHarnessOddChange), errors.Is(err, errHarnessOtherValue):
		return harnessWayIn(err.Error())
	case !errors.As(err, &unfit):
		return ""
	}
	in := struct {
		Path string `json:"path"`
	}{}
	if json.Unmarshal(toolCall.Arguments, &in) != nil || !harnessPlainName(in.Path) {
		return ""
	}
	return fmt.Sprintf(`Nothing was changed. See first what stands there now, read {"path":%q}, and copy oldText from it with the line beside it`, in.Path)
}

// The way on of a result, whose text has no stranger's words in it.
func (self *harnessCallResult) anotherWay() string {
	if self.untrusted || self.isReceipt {
		return ""
	}
	if self.isError {
		return self.way
	}
	if shell, ok := self.shellResult(); ok && shell.ExitCode != 0 && strings.TrimSpace(shell.Stdout+shell.Changed) == "" {
		if way := harnessWayIn(shell.Said); way != "" {
			return harnessOwnLines(way)
		}
	}
	return ""
}

// Has a refused call that came before say its other way in place of its answer, and says how it repeats that one: nil from the
// third time on.
func (self *harnessRepeat) refusedAgain(result *harnessCallResult) *harnessRepeat {
	if self == nil || self.Kind != harnessStallRefused && self.Kind != harnessStallFailed {
		return self
	}
	way := result.anotherWay()
	if way == "" {
		return self
	}
	result.text = way
	if 1 < self.count {
		return nil
	}
	return self
}
