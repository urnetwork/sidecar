package urhelp

import (
	"fmt"
	"slices"
	"strings"
)

// The most commands below one that a wrong use names all.
const namedCommandCount = 8

// What is wrong with args, the words past ur, which none of root's usage lines take, in one line. command is the one
// they are for (Match).
func Problem(root *Command, command *Command, args []string) string {
	_, words := root.Match(args)
	options := root.options(command, args)
	if len(words) == 0 && len(command.Forms) == 0 {
		return fmt.Sprintf("%s needs one of its commands: %s", command.Name(), strings.Join(command.names(), ", "))
	}
	if 0 < len(words) && 0 < len(command.Commands) && !command.Takes(words[0]) {
		text := fmt.Sprintf("%s has no command %q", command.Name(), words[0])
		if near := command.Nearest(words[0]); near != "" {
			return text + meant("", near)
		}
		if names := command.names(); 0 < len(command.Forms) && len(names) <= namedCommandCount {
			// its usage shows what it does by itself, and none of them
			return text + ": it has " + listed(names)
		}
		return text
	}
	if problem := OptionProblem(root, command, args); problem != "" {
		return problem
	}
	form := command.closest(words, options)
	if form == nil {
		return command.Name() + " doesn't take that"
	}
	if missing := form.missing(words, options); missing != "" {
		return fmt.Sprintf("%s needs %s", command.Name(), missing)
	}
	if _, most := form.parts.wordCounts(); 0 <= most && most < len(words) {
		if most == 0 {
			return fmt.Sprintf("%s takes no %q", command.Name(), words[0])
		}
		return fmt.Sprintf("%s takes no more after %q: quote words that belong together", command.Name(), words[most-1])
	}
	return command.Name() + " doesn't take these together"
}

// What is wrong with the options among args alone, "" for nothing.
func OptionProblem(root *Command, command *Command, args []string) string {
	for _, option := range root.options(command, args) {
		if problem := command.optionProblem(root, option); problem != "" {
			return problem
		}
	}
	return ""
}

// The options among args, read by command's usage lines first and then by all of them.
func (self *Command) options(command *Command, args []string) []*givenOption {
	forms := slices.Clone(command.Forms)
	for _, other := range self.All() {
		forms = append(forms, other.Forms...)
	}
	_, options := splitWords(args, forms)
	return options
}

// ls, read and rm.
func listed(names []string) string {
	last := len(names) - 1
	if last < 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:last], ", ") + " and " + names[last]
}

// ": did you mean ur mail list?", or nothing where no name is near.
func meant(before string, name string) string {
	if name == "" {
		return ""
	}
	return fmt.Sprintf(": did you mean %s%s?", before, name)
}

// The command below it that word is a slip of, as a person types it, "" for none.
func (self *Command) Nearest(word string) string {
	near := Nearest(word, self.names())
	if near == "" {
		return ""
	}
	return self.Name() + " " + near
}

// The last word of each command below it.
func (self *Command) names() []string {
	names := []string{}
	for _, command := range self.Commands {
		names = append(names, command.Path[len(command.Path)-1])
	}
	return names
}

// Whether a usage line of its own may have word past the command's.
func (self *Command) Takes(word string) bool {
	return slices.ContainsFunc(self.Forms, func(form *Form) bool {
		return 0 < len(form.Arguments) || slices.Contains(form.Words, word)
	})
}

// The options of its own usage lines, by name.
func (self *Command) optionNames() []string {
	names := []string{}
	for _, form := range self.Forms {
		for _, option := range form.Options {
			if !slices.Contains(names, option.Name) {
				names = append(names, option.Name)
			}
		}
	}
	return names
}

func (self *Command) optionProblem(root *Command, given *givenOption) string {
	names := self.optionNames()
	if !slices.Contains(names, given.name) {
		beginning := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !strings.HasPrefix(name, given.name) })
		if strings.HasPrefix(given.name, "--") && len(beginning) == 1 {
			// the parser takes a name's beginning for it
			return ""
		}
		text := fmt.Sprintf("%s has no option %s", self.Name(), given.name)
		if near := Nearest(given.name, names); near != "" {
			return text + meant("", near)
		}
		for _, command := range root.All() {
			if command != self && command.has(given.name) {
				return fmt.Sprintf("%s: %s has it", text, command.Name())
			}
		}
		return text
	}
	valued, bare := "", false
	for _, form := range self.Forms {
		for _, option := range form.Options {
			if option.Name == given.name {
				bare = bare || option.Bare || option.Value == ""
				if option.Value != "" {
					valued = option.Value
				}
			}
		}
	}
	switch {
	case valued != "" && !bare && !given.hasValue && strings.HasPrefix(given.name, "--"):
		return fmt.Sprintf("%s takes a value: %s=%s", given.name, given.name, valued)
	case valued == "" && given.hasValue:
		return fmt.Sprintf("%s takes no value", given.name)
	}
	return ""
}

// Its own usage line that is nearest to what was given, nil for none.
func (self *Command) closest(words []string, options []*givenOption) *Form {
	var closest *Form
	least := 0
	for _, form := range self.Forms {
		distance := 0
		for _, option := range options {
			if !form.has(option.name) {
				distance += 4
			}
		}
		for _, name := range form.parts.needed(options) {
			if strings.HasPrefix(name, "-") {
				distance += 2
			}
		}
		for _, word := range form.Words {
			if slices.Contains(words, word) {
				distance -= 2
			}
		}
		fewest, most := form.parts.wordCounts()
		if len(words) < fewest {
			distance += fewest - len(words)
		}
		if 0 <= most && most < len(words) {
			distance += len(words) - most
		}
		if closest == nil || distance < least {
			closest, least = form, distance
		}
	}
	return closest
}

// The first part of the line that has to be there and isn't, "" for none.
func (self *Form) missing(words []string, options []*givenOption) string {
	count := len(words)
	for _, needed := range self.parts.needed(options) {
		if strings.HasPrefix(needed, "-") {
			return needed
		}
		if count -= 1; count < 0 {
			return needed
		}
	}
	return ""
}

// The words, and the options not among those given, that the part can't be without.
func (self *usagePart) needed(options []*givenOption) []string {
	given := func(part *usagePart) bool {
		found := false
		part.walk(func(inner *usagePart) {
			found = found || inner.kind == usageOption && slices.ContainsFunc(options, func(option *givenOption) bool { return option.name == inner.text })
		})
		return found
	}
	needed := []string{}
	switch self.kind {
	case usageWord, usageArgument:
		return []string{self.text}
	case usageOption:
		if given(self) {
			return nil
		}
		if self.value != "" {
			return []string{self.text + "=" + self.value}
		}
		return []string{self.text}
	case usageAll:
		for _, part := range self.parts {
			needed = append(needed, part.needed(options)...)
		}
	case usageChoice:
		if given(self) {
			return nil
		}
		names := []string{}
		for _, part := range self.parts {
			inner := part.needed(options)
			if len(inner) == 0 {
				return nil
			}
			names = append(names, strings.Join(inner, " "))
		}
		return []string{strings.Join(names, " or ")}
	}
	return needed
}

// The name that word is a slip of, "" for none that is near enough: one letter off for a short word, and one more for
// every six letters. A word of one or two letters is near to too much to say.
func Nearest(word string, names []string) string {
	if len(word) < 3 {
		return ""
	}
	nearest, least := "", 2+len(word)/6
	for _, name := range names {
		if distance := wordDistance(word, name); distance < least {
			nearest, least = name, distance
		}
	}
	return nearest
}

// How many letters have to change, come, go or swap places to make one of the other.
func wordDistance(a string, b string) int {
	rows := make([][]int, len(a)+1)
	for i := range rows {
		rows[i] = make([]int, len(b)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(a); i += 1 {
		for j := 1; j <= len(b); j += 1 {
			changed := 1
			if a[i-1] == b[j-1] {
				changed = 0
			}
			rows[i][j] = min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+changed)
			if 1 < i && 1 < j && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				rows[i][j] = min(rows[i][j], rows[i-2][j-2]+1)
			}
		}
	}
	return rows[len(a)][len(b)]
}
