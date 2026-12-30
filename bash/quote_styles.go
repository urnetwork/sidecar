package bash

import (
	"strings"
	"unicode/utf8"
)

// The ways of ls and its like to write a name, by --quoting-style's words.
var quotingStyles = []string{"literal", "shell", "shell-always", "shell-escape", "shell-escape-always", "c", "c-maybe", "escape", "locale", "clocale"}

// A name in one of the styles, and whether that put quotes around it. more are characters that need them too.
func quotedAs(style string, name string, more string, byteLocale bool) (text string, quoted bool) {
	switch style {
	case "shell", "shell-always", "shell-escape", "shell-escape-always":
		always, escapes := strings.HasSuffix(style, "always"), strings.HasPrefix(style, "shell-escape")
		plain, hasOdd := name != "" && !(name == "{" || name == "}"), false
		eachLetter(name, byteLocale, func(letter string, printable bool) {
			if hasOdd = hasOdd || !printable; !printable && (escapes || letter[0] <= ' ') || strings.Contains(" '\"!$&()*;<=>[^`|?\\"+more, letter) {
				plain = false
			}
		})
		if name != "" && (name[0] == '#' || name[0] == '~') {
			plain = false
		}
		switch {
		case plain && !always:
			return name, false
		case hasOdd && escapes:
			return shellQuoted(name, true, byteLocale), true
		case strings.Contains(name, "'") && !strings.ContainsAny(name, "\"!$&()*;<=>[^`|?\\"):
			return `"` + name + `"`, true
		}
		return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'", true
	case "c", "c-maybe", "locale", "clocale":
		mark := `"`
		if style == "locale" {
			mark = "'"
		}
		text = escapedName(name, mark, byteLocale)
		if style == "c-maybe" && text == name {
			return name, false
		}
		return mark + text + mark, true
	case "escape":
		return escapedName(name, " "+more, byteLocale), false
	}
	return name, false
}

// A name with what can't be seen, a backslash and the marks written as C writes them.
func escapedName(name string, marks string, byteLocale bool) string {
	out := strings.Builder{}
	eachLetter(name, byteLocale, func(letter string, printable bool) {
		switch {
		case !printable:
			out.WriteString(escaped(letter))
		case letter == `\` || strings.Contains(marks, letter):
			out.WriteString(`\` + letter)
		default:
			out.WriteString(letter)
		}
	})
	return out.String()
}

// A name with a question mark for each character that can't be seen.
func shownName(name string, byteLocale bool) string {
	out := strings.Builder{}
	eachLetter(name, byteLocale, func(letter string, printable bool) {
		if !printable {
			letter = "?"
		}
		out.WriteString(letter)
	})
	return out.String()
}

// How many columns a text takes.
func textWidth(text string, byteLocale bool) int {
	if byteLocale {
		return len(text)
	}
	return utf8.RuneCountInString(text)
}
