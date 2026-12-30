//go:build !ios_extension && !sidecar_http

// A command's or a script's answer as the model reads it (DESIGN-COMPUTE §61.7): text as text, so that nothing in it has to
// be read back from an escaped form, and a line that a model copies is the file's own.
//
//	- lamp
//	- ladder from Wren
//	[sidecar] exit 2
//	sed: can't read none.md: No such file or directory
//	[sidecar] changed /evs/shed/list.md: 1 line changed
//	  3 - - ladder from Orin
//	  3 + - ladder from Wren
//
// What was printed comes first, as it is. How it ended stands there where it failed, printed nothing or wrote to standard
// error, whose lines follow. Then what we say of it: each of our lines begins with [sidecar] or stands indented below one
// that does, and a line of a program or a file that begins so is quoted, so that none can pass for ours
// (harness_own_lines.go). The UI and the record have the members by themselves.

package sidecar

import (
	"slices"
	"strconv"
	"strings"
)

// What a command printed, how it ended ("exit 1") where that has to be said, and what we say of it.
type harnessPrintedText struct {
	Stdout string
	Stderr string
	// How it ended, and whether that is worth a line although it printed something and no error.
	End       string
	IsEndTold bool
	Notes     []string
}

func (self *harnessPrintedText) text() string {
	parts := []string{}
	if self.Stdout != "" {
		parts = append(parts, harnessQuoteOwnLines(self.Stdout))
	}
	switch {
	case self.Stdout == "" && self.Stderr == "" && !self.IsEndTold && slices.ContainsFunc(self.Notes, func(note string) bool { return note != "" }):
		// what it did, or that it did nothing, stands below
	case self.Stdout == "" && self.Stderr == "":
		parts = append(parts, harnessOwnLines(self.End+", nothing was printed"))
	case self.IsEndTold || self.Stderr != "":
		parts = append(parts, harnessOwnLines(self.End))
	}
	if self.Stderr != "" {
		parts = append(parts, harnessQuoteBelowOwnLine(self.Stderr))
	}
	for _, note := range self.Notes {
		if note != "" {
			parts = append(parts, harnessOwnLines(note))
		}
	}
	text := &strings.Builder{}
	for i, part := range parts {
		text.WriteString(strings.ToValidUTF8(part, "\uFFFD"))
		if i < len(parts)-1 && !strings.HasSuffix(part, "\n") {
			text.WriteString("\n")
		}
	}
	return text.String()
}

func (self *harnessShellResult) text() string {
	end := "exit " + strconv.Itoa(self.ExitCode)
	if self.TimedOut {
		end += ", stopped at its time limit"
	}
	return (&harnessPrintedText{Stdout: self.Stdout, Stderr: self.Stderr, End: end, IsEndTold: self.ExitCode != 0 || self.TimedOut,
		Notes: []string{self.Said, self.Changed, self.Near, self.Files}}).text()
}
