package bash

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

const (
	readOnly    = os.O_RDONLY
	writeNew    = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	writeAppend = os.O_WRONLY | os.O_CREATE | os.O_APPEND
)

// The options a command takes, read as GNU's getopt_long reads them: short ones together, a value joined or next, a long
// name cut short where it is still the only one, options after operands, and -- before words that begin with a dash.
type optionSpec struct {
	// The short options, one letter each, a colon after one that takes a value and two after one whose value is joined.
	short string
	// The long ones, each to the short letter or the name it means. "=" at its end takes a value, "?" one it may leave out.
	long map[string]string
	// The long names in the order GNU's has them, where a message lists those that a short one may mean. "" is by name.
	order string
	// Options end at the first operand, as for env and timeout.
	inOrder bool
	// A number for an option, as grep -5.
	number string
	// Digits are taken as options, and the first ends the reading: it is a mistake that comes before those after it.
	noDigits bool
	// Asked of each word that would be an operand, with those after it. It may add to what is given, as sort +1 -2 means a
	// key, and answers how many words it took, 0 for an operand.
	operand func(parsed *options, words []string) int
	// The status of a mistake, 1 for none given.
	usage int
	// A command that knows letters alone, and takes -- for one too.
	isShort bool
}

func (self optionSpec) usageStatus() int {
	if self.usage == 0 {
		return 1
	}
	return self.usage
}

// One option as it was given.
type option struct {
	name  string
	value string
	// A long one came with its value, which may be empty, as --check= has it.
	joined bool
	// Which of the words it was in.
	word int
}

// The options and operands of a call, in the order they were given.
type options struct {
	given    []option
	operands []string
}

func (self *options) has(names ...string) bool {
	return slices.ContainsFunc(self.given, func(given option) bool { return slices.Contains(names, given.name) })
}

// The last value given, otherwise where there is none.
func (self *options) value(name string, otherwise string) string {
	for i := len(self.given) - 1; 0 <= i; i-- {
		if self.given[i].name == name {
			return self.given[i].value
		}
	}
	return otherwise
}

// The last given of some options that take each other's place, "" for none.
func (self *options) last(names ...string) string {
	for i := len(self.given) - 1; 0 <= i; i-- {
		if slices.Contains(names, self.given[i].name) {
			return self.given[i].name
		}
	}
	return ""
}

func parseOptions(args []string, spec optionSpec) (*options, error) {
	parsed := &options{}
	for i := 0; i < len(args); i++ {
		word := args[i]
		switch {
		case word == "--":
			parsed.operands = append(parsed.operands, args[i+1:]...)
			return parsed, nil
		case strings.HasPrefix(word, "--") && spec.isShort:
			return nil, errors.New("invalid option -- '-'")
		case strings.HasPrefix(word, "--"):
			_, value, joined := strings.Cut(word, "=")
			given, long, err := spec.longOption(word)
			if err != nil {
				return nil, err
			}
			name := strings.TrimRight(long, "=?")
			takes, may := strings.HasSuffix(long, "="), strings.HasSuffix(long, "?")
			switch {
			case joined && !takes && !may:
				return nil, fmt.Errorf("option '--%s' doesn't allow an argument", name)
			case takes && !joined:
				if i+1 == len(args) {
					return nil, fmt.Errorf("option '--%s' requires an argument", name)
				}
				i++
				value = args[i]
			}
			parsed.given = append(parsed.given, option{name: given, value: value, joined: joined, word: i})
		case spec.number != "" && 1 < len(word) && word[0] == '-' && isDigits(word[1:]):
			parsed.given = append(parsed.given, option{name: spec.number, value: word[1:]})
		case 1 < len(word) && word[0] == '-':
			for rest := word[1:]; rest != ""; {
				letter := rest[:1]
				rest = rest[1:]
				if spec.noDigits && isDigits(letter) {
					parsed.given = append(parsed.given, option{name: letter, word: i})
					return parsed, nil
				}
				at := strings.Index(spec.short, letter)
				if at < 0 || letter == ":" {
					return nil, fmt.Errorf("invalid option -- '%s'", letter)
				}
				after := spec.short[at+1:]
				given := option{name: letter, word: i}
				switch {
				case strings.HasPrefix(after, "::"):
					given.value, rest = rest, ""
				case strings.HasPrefix(after, ":"):
					if rest == "" {
						if i+1 == len(args) {
							return nil, fmt.Errorf("option requires an argument -- '%s'", letter)
						}
						i++
						rest = args[i]
					}
					given.value, rest = rest, ""
				}
				parsed.given = append(parsed.given, given)
			}
		default:
			if spec.inOrder {
				parsed.operands = append(parsed.operands, args[i:]...)
				return parsed, nil
			}
			if spec.operand != nil {
				if taken := spec.operand(parsed, args[i:]); 0 < taken {
					i += taken - 1
					continue
				}
			}
			parsed.operands = append(parsed.operands, word)
		}
	}
	return parsed, nil
}

// A long option by its name or the start of it: what it means, and as the spec has it.
func (self optionSpec) longOption(word string) (given string, long string, err error) {
	name, _, _ := strings.Cut(word[2:], "=")
	matches := []string{}
	for long := range self.long {
		whole := strings.TrimRight(long, "=?")
		if whole == name {
			matches = []string{long}
			break
		}
		// --version is a question to every one of GNU's, and never short for another, as for sort's --version-sort
		if name != "" && name != "version" && name != "help" && strings.HasPrefix(whole, name) {
			matches = append(matches, long)
		}
	}
	if len(matches) == 0 {
		return "", "", fmt.Errorf("unrecognized option '%s'", word)
	}
	names := strings.Fields(self.order)
	plain := func(long string) string { return strings.TrimRight(long, "=?") }
	slices.SortFunc(matches, func(a string, b string) int {
		return cmp.Or(cmp.Compare(slices.Index(names, plain(a)), slices.Index(names, plain(b))), cmp.Compare(a, b))
	})
	// one that means the same as the first is no other choice
	first := matches[0]
	others := slices.DeleteFunc(slices.Clone(matches[1:]), func(long string) bool {
		return self.long[long] != "" && self.long[long] == self.long[first] && long[len(plain(long)):] == first[len(plain(first)):]
	})
	if 0 < len(others) {
		text := fmt.Sprintf("option '%s' is ambiguous; possibilities:", word)
		for _, long := range append([]string{first}, others...) {
			text += " '--" + plain(long) + "'"
		}
		return "", "", errors.New(text)
	}
	if self.long[first] == "" {
		return "", "", errors.New("option '--" + name + "' isn't supported here")
	}
	return self.long[first], first, nil
}

func isDigits(text string) bool {
	return text != "" && !strings.ContainsFunc(text, func(c rune) bool { return c < '0' || '9' < c })
}
