package bash

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Whether the script's locale is one of bytes, as C is: it is asked for by name. A script that says nothing has UTF-8, as
// a person's terminal does.
func (self *Call) isByteLocale() bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if value := self.Env(name); value != "" {
			return value == "C" || value == "POSIX"
		}
	}
	return false
}

// A file's name in a message as most of GNU's commands say it: plain where the shell would take it so.
func (self *Call) quoteName(name string) string {
	return shellQuoted(name, false, self.isByteLocale())
}

// A file's name in a message that always has it between quotes, as "cannot open 'a.txt' for reading".
func (self *Call) quoteFile(name string) string {
	return shellQuoted(name, true, self.isByteLocale())
}

// A word that was no name, as "invalid number of lines: 'x'": between quotes, with what can't be seen as C writes it.
func (self *Call) quoteWord(word string) string {
	out := strings.Builder{}
	eachLetter(word, self.isByteLocale(), func(letter string, printable bool) {
		switch {
		case letter == "'" || letter == `\`:
			out.WriteString(`\` + letter)
		case printable:
			out.WriteString(letter)
		default:
			out.WriteString(escaped(letter))
		}
	})
	return "'" + out.String() + "'"
}

// How many columns a text takes: a byte each in a locale of bytes, and none for what controls a terminal.
func (self *Call) textWidth(text string) int {
	width := 0
	eachLetter(text, self.isByteLocale(), func(letter string, printable bool) {
		c, _ := utf8.DecodeRuneInString(letter)
		switch {
		case printable:
			width += int(letterWidth(c))
		case utf8.RuneSelf <= letter[0]:
			width += 1
		}
	})
	return width
}

// Calls visit with each character of text, a byte each in a locale of bytes and where they aren't UTF-8.
func eachLetter(text string, byteLocale bool, visit func(letter string, printable bool)) {
	for at := 0; at < len(text); {
		size, printable := 1, 0x20 <= text[at] && text[at] < 0x7f
		if utf8.RuneSelf <= text[at] && !byteLocale {
			c, count := utf8.DecodeRuneInString(text[at:])
			size, printable = count, 1 < count && unicode.IsPrint(c)
		}
		visit(text[at:at+size], printable)
		at += size
	}
}

// The bytes of a character that can't be printed, as $'…' takes them.
func escaped(letter string) string {
	if at := strings.IndexByte("\a\b\f\n\r\t\v", letter[0]); 0 <= at {
		return `\` + `abfnrtv`[at:at+1]
	}
	out := strings.Builder{}
	for _, c := range []byte(letter) {
		fmt.Fprintf(&out, `\%03o`, c)
	}
	return out.String()
}

// A name as the shell takes it, in the form GNU's quotearg gives it: double quotes where an apostrophe is all that needs
// any, and $'\n' for what can't be printed. A plain one stays as it is, but where always is set.
func shellQuoted(name string, always bool, byteLocale bool) string {
	plain, apostrophe, double := name != "", false, true
	at := 0
	eachLetter(name, byteLocale, func(letter string, printable bool) {
		switch {
		case letter == "'":
			plain, apostrophe = false, true
		case !printable:
			plain, double = false, false
		case letter == " ":
			plain = false
		case letter == "#" || letter == "~":
			// special where the word begins
			if at == 0 {
				plain = false
			}
		case letter == "{" || letter == "}":
			plain, double = plain && 1 < len(name), double && 1 < len(name)
		case letter == ":":
			// quoted, since a message puts one after the name
			plain = false
		case strings.Contains("!\"$&()*;<=>[^`|?\\", letter):
			plain, double = false, false
		}
		at += len(letter)
	})
	switch {
	case plain && !always:
		return name
	case apostrophe && double:
		return `"` + name + `"`
	}
	out, inEscape := strings.Builder{}, false
	out.WriteByte('\'')
	eachLetter(name, byteLocale, func(letter string, printable bool) {
		if !printable {
			if !inEscape {
				out.WriteString(`'$'`)
				inEscape = true
			}
			out.WriteString(escaped(letter))
			return
		}
		if letter == "'" {
			// it ends the quotes and begins them again, after an escape too
			inEscape = false
			out.WriteString(`'\''`)
			return
		}
		if inEscape {
			out.WriteString(`''`)
			inEscape = false
		}
		out.WriteString(letter)
	})
	out.WriteByte('\'')
	return out.String()
}
