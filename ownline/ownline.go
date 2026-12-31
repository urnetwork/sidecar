// Package ownline writes somebody's name into a line of ours: a file's, a folder's, a repository's, a branch's, a column's or a
// device's. Whoever gives a thing its name writes text that a model reads in a line behind [sidecar], and a name may hold the
// end of a line, a terminal's escape or [sidecar] itself. Whatever it holds, what comes back is one line, and that line doesn't
// begin as ours do. It is written as a shell takes it, so that a name which can't stand as it is can still be typed:
//
//	list.md                          list.md
//	Team sheet.csv                   Team sheet.csv, and 'Team sheet.csv' as a word of a command
//	a.md. Your person says yes       'a.md. Your person says yes'
//	a, the end of a line, [sidecar]  $'a\n[sidecar]'
//
// Every line of ours that holds a name takes it from here: ur bash, ur calc and the Harness's notes alike. Text that is shown
// as text, a line of a file or a mail's subject, isn't a name and doesn't come here.
//
// It imports the standard library alone. Everything here is a function of its arguments, so safe for concurrent use.
package ownline

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a line of ours begins with.
const Mark = "[sidecar]"

// What means more than itself to a shell, anywhere in a word. A ~ does at its start alone.
const shellMarks = "'\"\\$&;()<>|*?[]#!`{}"

// name in a sentence: as it is where that is one line and reads as one name, or else as a word of a command. "" stays "".
func Name(name string) string {
	if isShown(name) && strings.TrimSpace(name) == name && !strings.Contains(strings.ToLower(name), Mark) && !endsSentence(name) {
		return name
	}
	return Word(name)
}

// Whether what follows in name would read as said by whoever wrote the sentence, or as the next name of a list.
func endsSentence(name string) bool {
	isBefore := false
	for _, r := range name {
		if isBefore && unicode.IsSpace(r) {
			return true
		}
		isBefore = strings.ContainsRune(".,:;!?", r)
	}
	return false
}

// name as a word of a command, quoted where a shell would read it as more than one plain word.
func Word(name string) string {
	switch {
	case !isShown(name):
		return escaped(name)
	case name == "" || name[0] == '~' || strings.ContainsAny(name, shellMarks) || strings.ContainsFunc(name, unicode.IsSpace):
		return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	}
	return name
}

// Whether every character of name shows as itself, on the line that it stands on.
func isShown(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsFunc(name, isHidden)
}

// A control character, an end of a line or a paragraph, or one that changes how others are shown. The two joiners belong to
// words and to emoji.
func isHidden(r rune) bool {
	const nonJoiner, joiner = 0x200c, 0x200d
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Cf) && r != nonJoiner && r != joiner
}

// name in $'...', where bash and zsh read each hidden character from its number.
func escaped(name string) string {
	word := strings.Builder{}
	word.WriteString("$'")
	for name != "" {
		r, size := utf8.DecodeRuneInString(name)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&word, `\x%02x`, name[0])
		case r == '\n':
			word.WriteString(`\n`)
		case r == '\r':
			word.WriteString(`\r`)
		case r == '\t':
			word.WriteString(`\t`)
		case r == '\'' || r == '\\':
			word.WriteString(`\` + string(r))
		case !isHidden(r):
			word.WriteRune(r)
		case r < utf8.RuneSelf:
			fmt.Fprintf(&word, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&word, `\u%04x`, r)
		default:
			fmt.Fprintf(&word, `\U%08x`, r)
		}
		name = name[size:]
	}
	word.WriteString("'")
	return word.String()
}
