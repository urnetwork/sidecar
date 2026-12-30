//go:build !ios_extension && !sidecar_http

// Names and words as a note or a command has them. In every app, since a request for a new repository says its command
// where there is no git tool too.

package sidecar

import (
	"fmt"
	"strings"
	"unicode"
)

// A file's name in a line of ours, in quotation marks where it could be read as more than a name.
func gitNoteName(name string) string {
	if strings.ContainsFunc(name, func(one rune) bool {
		return !unicode.IsLetter(one) && !unicode.IsDigit(one) && !strings.ContainsRune("._-+@~/", one)
	}) {
		return fmt.Sprintf("%q", name)
	}
	return name
}

// A word of a command as a shell and a person read it: in quotation marks where it holds more than a name does.
func gitWord(word string) string {
	if gitNoteName(word) == word {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}
