//go:build !ios_extension && !sidecar_http

// What two files' lines have in common, for harness_own_older_text.go: by their words alone.

package sidecar

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A heading of # or a line that ends with a colon and is no item of a list, in small letters and without its mark, "" for any
// other line.
func harnessHeadingOf(line string) string {
	line = strings.TrimSpace(line)
	label, isLabel := strings.CutSuffix(line, ":")
	if !strings.HasPrefix(line, "#") && (!isLabel || harnessListItem.MatchString(line)) {
		return ""
	}
	return strings.ToLower(harnessUnmarkedLine(label))
}

// The heading that a line stands under, its own for one that is a heading, "" for none.
func harnessHeadingOver(lines []string, at int) string {
	for ; 0 <= at; at -= 1 {
		if heading := harnessHeadingOf(lines[at]); heading != "" {
			return heading
		}
	}
	return ""
}

// The words of a line that have three letters or more, each once.
func harnessLongWords(line string) []string {
	words := []string{}
	for _, word := range harnessLineWords(line) {
		if 3 <= utf8.RuneCountInString(word) && strings.ContainsFunc(word, unicode.IsLetter) && !slices.Contains(words, word) {
			words = append(words, word)
		}
	}
	return words
}

// Whether two lines are on the same thing: they share two words or more, and half of the shorter one's.
func harnessIsOnSameWords(line string, other string) bool {
	words, otherWords := harnessLongWords(line), harnessLongWords(other)
	shared := harnessWordsShared(words, otherWords, true)
	return 2 <= shared && min(len(words), len(otherWords)) <= 2*shared
}

// Whether lines that are gone from a file are its own part on what a line of another file says: under the same heading, which
// went with them, or on the same words.
func harnessIsOwnPart(gone []string, came string, heading string) bool {
	return slices.ContainsFunc(gone, func(line string) bool {
		return heading != "" && harnessHeadingOf(line) == heading || harnessIsOnSameWords(line, came)
	})
}
