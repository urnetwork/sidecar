//go:build !ios_extension && !sidecar_http

// Why sed -i changed nothing (DESIGN-COMPUTE §33.8). A pattern that spanned two lines fitted none, the answer began with
// "exit 0", and the change was reported as made.
//
//	lines    a pattern with a line end in it, whose parts stand on lines that follow each other: those lines
//	why      else the line that it fits but for white space, capitals or a sign (harness_missed_why.go)
//	nearest  else the line that holds the most of its words
//
// Of the first file that sed left as it was, and of nothing more than the script itself read.

package sidecar

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// A line end in a pattern of sed.
var harnessPatternLineEnd = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\\n|\\?\n`) })

// Adds to what the lines say of a file that sed left as it was what it looked for and nearly found.
func (self *harnessShellNoter) withMissed(ctx context.Context, lines []string) []string {
	if len(lines) == 0 || len(self.seen.unchanged) == 0 || !strings.HasPrefix(lines[len(lines)-1], "Nothing was changed: ") {
		return lines
	}
	if self.withMissedWhy(ctx, lines) {
		return lines
	}
	name := self.seen.unchanged[0].name
	said := self.missedIn(ctx, self.seen.unchanged[0])
	if said == "" {
		return lines
	}
	last := &lines[len(lines)-1]
	if 1 < len(self.seen.unchanged) {
		said = strings.Replace(said, "The nearest is line", "The nearest in "+harnessShownName(name)+" is line", 1)
	}
	*last += ". " + said
	return lines
}

// What is near in a file to the patterns that didn't fit in it, "" for nothing.
func (self *harnessShellNoter) missedIn(ctx context.Context, one *harnessShellUnchanged) string {
	place := self.placeOf(one.name)
	if place == nil || len(one.patterns) == 0 {
		return ""
	}
	text := self.text(self.read(ctx, *place, 0))
	if text == nil {
		return ""
	}
	return self.missed(one.patterns, *text)
}

func (self *harnessShellNoter) missed(patterns []string, text string) string {
	// what the person hid goes before a line is cut, which would leave a part of it
	settings, lines := self.seen.settings, harnessTextLines(self.seen.check(text))
	quoted := func(line string) string { return strconv.Quote(harnessNoteLine(line, 0, settings.HarnessNoteSettings)) }
	for _, pattern := range patterns {
		parts := []string{}
		for _, part := range harnessPatternLineEnd().Split(pattern, -1) {
			parts = append(parts, strings.Join(strings.Fields(harnessPatternText(part, &HarnessScriptSearch{})), " "))
		}
		if len(parts) < 2 {
			continue
		}
		first := "sed takes one line at a time, and the pattern has a line end in it"
		if strings.Join(parts, "") == "" {
			return first
		}
		for at := range max(0, len(lines)-len(parts)+1) {
			isThere := true
			for i, part := range parts {
				isThere = isThere && strings.Contains(strings.Join(strings.Fields(harnessPatternText(lines[at+i], &HarnessScriptSearch{})), " "), part)
			}
			if !isThere {
				continue
			}
			said := []string{fmt.Sprintf("sed takes one line at a time, and that text stands on %d:", len(parts))}
			for i := range min(len(parts), settings.LineCount) {
				said = append(said, "  "+strconv.Itoa(at+i+1)+"  "+quoted(lines[at+i]))
			}
			return strings.Join(said, "\n")
		}
		return first
	}
	search := newHarnessNearSearch(&HarnessScriptSearch{Patterns: patterns}, settings.Near, func(text string) string { return text }, nil)
	search.File("")
	for i, line := range lines {
		search.Line(i+1, []byte(line))
	}
	if files := search.nearest(); len(files) != 0 {
		if held := harnessBitCount(files[0].lineHeld); len(search.words) <= 2*held {
			return "The nearest is line " + strconv.Itoa(files[0].line) + ": " + quoted(files[0].text)
		}
		return ""
	}
	if tokens := search.nearestTokens(); len(tokens) != 0 && len(search.words) <= 2 && slices.Contains([]int{1, 2}, tokens[0].distance) {
		return "The nearest is line " + strconv.Itoa(tokens[0].line) + ": " + quoted(tokens[0].shown)
	}
	return ""
}
