//go:build !ios_extension && !sidecar_http

// The calls of sed that an answer offers for one line of a file (DESIGN-COMPUTE §31.5). A model may run such a call twice, or
// late, after another call moved the lines. So each finds its line by the line's words, and run once more it changes nothing:
//
//	take out  sed -i '/^- Oil the lamp$/d' FILE
//	replace   sed -i '/^- Oil the lamp$/c\- Buy oil' FILE
//	add       grep -qxF -e '- Buy oil' FILE || sed -i '/^- Oil the lamp$/a\- Buy oil' FILE
//	swap      sed -i 's/Pier 6/Dock 9/g' FILE...
//
// A line that stands in the file more than once has its number beside its words, where that still holds. What can't be said so
// isn't offered: the answer says what is so, and leaves the call to the model.

package sidecar

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// How long a text in a call that is offered may be.
const harnessOfferedCharCount = 160

// Whether texts can stand in a call that is offered: as they are, short, and each on one line.
func harnessIsOffered(texts ...string) bool {
	return !slices.ContainsFunc(texts, func(text string) bool {
		return HarnessSanitizeLine(text) != text || strings.ContainsAny(text, "\r\n") || harnessOfferedCharCount < utf8.RuneCountInString(text)
	})
}

// A word in the single quotes of a shell.
func harnessShellQuoted(text string) string { return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'" }

// A text as a pattern of sed's that fits that text alone.
func harnessSedPattern(text string) string {
	pattern := strings.Builder{}
	for _, letter := range text {
		if strings.ContainsRune(`\/.*[^$`, letter) {
			pattern.WriteByte('\\')
		}
		pattern.WriteRune(letter)
	}
	return pattern.String()
}

// sed's address of the lines that say this and nothing else.
func harnessSedLine(line string) string { return "/^" + harnessSedPattern(line) + "$/" }

// Lines as sed's a, c and i take them, all in one line of the command.
func harnessSedLines(lines []string) string {
	return `\` + strings.ReplaceAll(strings.ReplaceAll(strings.Join(lines, "\n"), `\`, `\\`), "\n", `\n`)
}

// A line of a file that a call is offered for.
type harnessOfferedLine struct {
	// The file by its whole name and as it stands, and the line's number, counted from 1.
	name    string
	content string
	number  int
}

// Its words, and how often they stand in the file as a line. false where a call can't name it.
func (self *harnessOfferedLine) line() (line string, count int, ok bool) {
	lines := harnessTextLines(self.content)
	if self.number < 1 || len(lines) < self.number || strings.Contains(self.content, "\r") {
		return "", 0, false
	}
	line = lines[self.number-1]
	for _, other := range lines {
		if other == line {
			count += 1
		}
	}
	return line, count, strings.TrimSpace(line) != "" && harnessIsOffered(line)
}

func (self *harnessOfferedLine) sed(script string) string {
	return "sed -i " + harnessShellQuoted(script) + " " + harnessNoteWord(self.name)
}

// The call that takes the line out, "" for none.
func (self *harnessOfferedLine) takeOut() string {
	line, count, ok := self.line()
	switch lines := harnessTextLines(self.content); {
	case !ok:
		return ""
	case count == 1:
		return self.sed(harnessSedLine(line) + "d")
	case self.number < len(lines) && lines[self.number] == line:
		// the second time it would take the next one
		return ""
	}
	return self.sed(strconv.Itoa(self.number) + "{" + harnessSedLine(line) + "d}")
}

// The call that puts lines in its place, "" for none.
func (self *harnessOfferedLine) replaceBy(now []string) string {
	line, count, ok := self.line()
	switch {
	case !ok || len(now) == 0 || !harnessIsOffered(now...):
		return ""
	case count == 1 && !slices.Contains(now, line):
		return self.sed(harnessSedLine(line) + "c" + harnessSedLines(now))
	case len(now) == 1:
		return self.sed(strconv.Itoa(self.number) + "c" + harnessSedLines(now))
	}
	return ""
}

// The call that puts lines below it, or over it, "" for none. It looks first whether one of them stands there by now.
func (self *harnessOfferedLine) add(isOver bool, added []string) string {
	line, count, ok := self.line()
	lines := harnessTextLines(self.content)
	at := slices.IndexFunc(added, func(one string) bool { return strings.TrimSpace(one) != "" && !slices.Contains(lines, one) })
	if !ok || at < 0 || !harnessIsOffered(added...) {
		return ""
	}
	address, command := harnessSedLine(line), map[bool]string{true: "i", false: "a"}[isOver]
	if count != 1 {
		address = strconv.Itoa(self.number)
	}
	return "grep -qxF -e " + harnessShellQuoted(added[at]) + " " + harnessNoteWord(self.name) + " || " + self.sed(address+command+harnessSedLines(added))
}

// The call that puts one text in place of another wherever it stands in files, content being all that they hold: "" where that
// would hit another word or number too, and where the new text has the old one in it, since it would grow each time.
func harnessOfferedSwap(names []string, content string, old string, now string) string {
	if strings.TrimSpace(old) == "" || now == "" || !harnessIsOffered(old, now) || strings.Contains(now, old) {
		return ""
	}
	first, _ := utf8.DecodeRuneInString(old)
	last, _ := utf8.DecodeLastRuneInString(old)
	isPlain := func(letter rune) bool { return letter < utf8.RuneSelf && unicode.IsLetter(letter) }
	pattern := harnessSedPattern(old)
	if harnessHasLongerWord(content, old) {
		if !isPlain(first) || !isPlain(last) {
			// sed leaves a longer number by itself, and a longer word only where the pattern says so
			return ""
		}
		pattern = `\b` + pattern + `\b`
	}
	call := "sed -i " + harnessShellQuoted("s/"+pattern+"/"+strings.NewReplacer(`\`, `\\`, "/", `\/`, "&", `\&`).Replace(now)+"/g")
	for _, name := range names {
		call += " " + harnessNoteWord(name)
	}
	return call
}

// Whether a text stands somewhere in content as a part of a longer word.
func harnessHasLongerWord(content string, text string) bool {
	for at := 0; ; {
		next := strings.Index(content[at:], text)
		if next < 0 {
			return false
		}
		from := at + next
		end := from + len(text)
		before, _ := utf8.DecodeLastRuneInString(content[:from])
		after, _ := utf8.DecodeRuneInString(content[end:])
		first, _ := utf8.DecodeRuneInString(text)
		last, _ := utf8.DecodeLastRuneInString(text)
		if from != 0 && unicode.IsLetter(before) && unicode.IsLetter(first) || end != len(content) && unicode.IsLetter(after) && unicode.IsLetter(last) {
			return true
		}
		at = end
	}
}
