package bash

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// How a command's regular expression is written.
type regexKind int

const (
	regexBasic regexKind = iota
	regexExtended
	regexPerl
	regexFixed
)

var errBackreference = errors.New("a back-reference in a pattern isn't supported here")

// A shell's file pattern as find -name and -path match it: * and ? take a slash and a dot too.
func globPattern(pattern string) (*regexp.Regexp, error) {
	out := strings.Builder{}
	out.WriteString(`(?s)^`)
	for at := 0; at < len(pattern); {
		switch pattern[at] {
		case '*':
			out.WriteString(`.*`)
		case '?':
			out.WriteByte('.')
		case '[':
			class := pattern[at:]
			if 1 < len(class) && class[1] == '!' {
				class = "[^" + class[2:]
			}
			if text, end, err := translateClass(class, 0); err == nil {
				out.WriteString(text)
				at += end
				continue
			}
			out.WriteString(`\[`)
		case '\\':
			if at+1 < len(pattern) {
				at += 1
			}
			_, size := utf8.DecodeRuneInString(pattern[at:])
			out.WriteString(regexp.QuoteMeta(pattern[at : at+size]))
			at += size
			continue
		default:
			_, size := utf8.DecodeRuneInString(pattern[at:])
			out.WriteString(regexp.QuoteMeta(pattern[at : at+size]))
			at += size
			continue
		}
		at += 1
	}
	out.WriteByte('$')
	return regexp.Compile(out.String())
}

// Compiles a pattern as grep, sed, find and expr mean it: POSIX's leftmost longest match, and GNU's \w \b \< \> \+ \?
// and \|. A match takes time in proportion to the text whatever the pattern, so that none can hang a script.
func compileRegex(pattern string, kind regexKind, ignoreCase bool, lines bool) (*regexp.Regexp, error) {
	var text string
	var err error
	switch kind {
	case regexFixed:
		text = regexp.QuoteMeta(pattern)
	case regexPerl:
		text = pattern
	default:
		text, err = translateRegex(pattern, kind == regexExtended)
	}
	if err != nil {
		return nil, err
	}
	flags := ""
	if ignoreCase {
		flags += "i"
	}
	if lines {
		flags += "m"
	}
	if flags != "" {
		text = "(?" + flags + ")" + text
	}
	compiled, err := regexp.Compile(text)
	if err != nil {
		return nil, errors.New(strings.TrimPrefix(err.Error(), "error parsing regexp: "))
	}
	if kind == regexBasic || kind == regexExtended {
		compiled.Longest()
	}
	return compiled, nil
}

// A POSIX pattern in Go's syntax.
func translateRegex(pattern string, extended bool) (string, error) {
	out := strings.Builder{}
	depth := 0
	// where an expression begins, a * is itself and in a basic one ^ is an anchor
	begin := true
	for at := 0; at < len(pattern); {
		c := pattern[at]
		special := ""
		switch {
		case c == '\\':
			if at+1 == len(pattern) {
				return "", errors.New("Trailing backslash")
			}
			next := pattern[at+1]
			at += 2
			switch {
			case !extended && strings.IndexByte("(){}|+?", next) >= 0:
				special = string(next)
			case '1' <= next && next <= '9':
				return "", errBackreference
			case next == '<':
				out.WriteString(`\b(?:)`)
				begin = false
				continue
			case next == '>':
				out.WriteString(`\b`)
				begin = false
				continue
			case strings.IndexByte("wWsSbB", next) >= 0:
				out.WriteString(`\` + string(next))
				begin = false
				continue
			case next == '`':
				out.WriteString(`\A`)
				continue
			case next == '\'':
				out.WriteString(`\z`)
				continue
			case next == 'n':
				out.WriteString(`\n`)
				begin = false
				continue
			case next == 't':
				out.WriteString(`\t`)
				begin = false
				continue
			default:
				out.WriteString(regexp.QuoteMeta(string(next)))
				begin = false
				continue
			}
		case c == '[':
			class, end, err := translateClass(pattern, at)
			if err != nil {
				return "", err
			}
			out.WriteString(class)
			at = end
			begin = false
			continue
		case extended && strings.IndexByte("(){}|+?", c) >= 0:
			special = string(c)
			at += 1
		case c == '*':
			at += 1
			if begin {
				out.WriteString(`\*`)
				begin = false
				continue
			}
			// a repeat of a repeat means the same as one
			if !strings.HasSuffix(out.String(), "*") || strings.HasSuffix(out.String(), `\*`) {
				out.WriteByte('*')
			}
			continue
		case c == '^':
			at += 1
			if extended || begin {
				out.WriteByte('^')
			} else {
				out.WriteString(`\^`)
			}
			continue
		case c == '$':
			at += 1
			rest := pattern[at:]
			if extended || rest == "" || strings.HasPrefix(rest, `\)`) || strings.HasPrefix(rest, `\|`) {
				out.WriteByte('$')
			} else {
				out.WriteString(`\$`)
			}
			begin = false
			continue
		case c == '.':
			at += 1
			out.WriteByte('.')
			begin = false
			continue
		default:
			_, size := utf8.DecodeRuneInString(pattern[at:])
			out.WriteString(regexp.QuoteMeta(pattern[at : at+size]))
			at += size
			begin = false
			continue
		}
		switch special {
		case "(":
			depth += 1
			out.WriteByte('(')
			begin = true
		case ")":
			if depth == 0 {
				if extended {
					return "", errors.New("Unmatched ) or \\)")
				}
				return "", errors.New("Unmatched ) or \\)")
			}
			depth -= 1
			out.WriteByte(')')
			begin = false
		case "|":
			out.WriteByte('|')
			begin = true
		case "+", "?":
			if begin {
				out.WriteString(`\` + special)
				begin = false
				continue
			}
			out.WriteString(special)
		case "{":
			closing := `\}`
			if extended {
				closing = "}"
			}
			bounds, _, closed := strings.Cut(pattern[at:], closing)
			first, second, ranged := strings.Cut(bounds, ",")
			valid := closed && (isDigits(first) || first == "" && ranged) && (second == "" || isDigits(second))
			if !valid || begin {
				if extended {
					out.WriteString(`\{`)
					begin = false
					continue
				}
				return "", errors.New("Invalid preceding regular expression")
			}
			if first == "" {
				first = "0"
			}
			if ranged {
				first += "," + second
			}
			out.WriteString("{" + first + "}")
			at += len(bounds) + len(closing)
		case "}":
			out.WriteString(`\}`)
			begin = false
		}
	}
	if depth != 0 {
		return "", errors.New("Unmatched ( or \\(")
	}
	return out.String(), nil
}

// A bracket expression, where POSIX takes a backslash as itself and ] first as itself.
func translateClass(pattern string, at int) (class string, end int, err error) {
	out := strings.Builder{}
	out.WriteByte('[')
	at += 1
	if at < len(pattern) && pattern[at] == '^' {
		out.WriteByte('^')
		at += 1
	}
	for first := true; ; first = false {
		if len(pattern) <= at {
			return "", 0, errors.New("Unmatched [, [^, [:, [., or [=")
		}
		c := pattern[at]
		if c == ']' && !first {
			out.WriteByte(']')
			return out.String(), at + 1, nil
		}
		if c == '[' && at+1 < len(pattern) && strings.IndexByte(":.=", pattern[at+1]) >= 0 {
			kind := pattern[at+1 : at+2]
			name, _, ok := strings.Cut(pattern[at+2:], kind+"]")
			if ok {
				if kind == ":" {
					out.WriteString("[:" + name + ":]")
				} else {
					out.WriteString(regexp.QuoteMeta(name))
				}
				at += len(name) + 4
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(pattern[at:])
		switch c {
		case '\\':
			// GNU's sed reads these inside brackets too, and nobody means a backslash and an n
			if at+1 < len(pattern) && strings.IndexByte("nt", pattern[at+1]) >= 0 {
				out.WriteString(pattern[at : at+2])
				at += 2
				continue
			}
			out.WriteString(`\\`)
		case '[', ']', '^', '&', '~':
			out.WriteString(`\` + string(c))
		default:
			out.WriteString(pattern[at : at+size])
		}
		at += size
	}
}
