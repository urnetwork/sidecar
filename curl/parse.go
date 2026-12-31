package curl

import (
	"context"
	"errors"
	"strings"
)

// Reads the words of a call into its operations.
func (self *run) parseWords(ctx context.Context) error {
	words := self.args.Words
	hasFlags := true
	for i := 0; i < len(words); i++ {
		word := words[i]
		if hasFlags && word == "--" {
			hasFlags = false
			continue
		}
		if !hasFlags || !strings.HasPrefix(word, "-") {
			if err := self.addUrl(ctx, self.last(), word); err != nil {
				return self.sayUsage(word, err)
			}
			continue
		}
		next := (*string)(nil)
		if i+1 < len(words) {
			next = &words[i+1]
		}
		isUsed, err := self.parseOption(ctx, word, next)
		if err != nil {
			return self.sayUsage(word, err)
		}
		if isUsed {
			i++
		}
	}
	if operation := self.last(); operation.usesHeaderName && operation.resumesByFile {
		return self.sayUsage(":", errResumeName)
	}
	return nil
}

// Says what is wrong with a word, and answers the status as an error. What was asked to be shown is shown.
func (self *run) sayUsage(word string, err error) error {
	if asked := (*shown)(nil); errors.As(err, &asked) {
		return err
	}
	usage := (*usageError)(nil)
	if !errors.As(err, &usage) {
		usage = &usageError{text: err.Error(), status: StatusUsage}
	}
	text := "option " + word + ": " + usage.text
	if word == ":" {
		text = usage.text
	}
	if usage.isRefusal {
		self.print("curl: " + text + "\n")
		return &Failure{Status: usage.status, isSaid: true}
	}
	if usage == errUnknownOption && strings.HasPrefix(word, "--") {
		name, value, hasValue := strings.Cut(strings.TrimPrefix(word, "--"), "=")
		if made := options()[name]; made != nil && hasValue && made.value != valueNone && made.value != valueSwitch {
			text += ". The value is a word of its own: --" + name + " '" + value + "'"
		} else if nearest := nearestOption(strings.TrimPrefix(name, "no-")); nearest != "" {
			text += ". The nearest is --" + nearest
		}
	}
	self.print("curl: " + text + "\ncurl: try 'curl --help' or 'curl --manual' for more information\n")
	return &Failure{Status: usage.status, isSaid: true}
}

func (self *run) last() *operation { return self.operations[len(self.operations)-1] }

// Reads one word of options: a long one, or letters that may stand together. isUsed says that the next word was its value.
func (self *run) parseOption(ctx context.Context, word string, next *string) (isUsed bool, err error) {
	name, isLong := strings.CutPrefix(word, "--")
	if !isLong && !strings.HasPrefix(word, "-") {
		// an option in a file needs no dashes
		isLong = true
	}
	if isLong {
		on := true
		if rest, ok := strings.CutPrefix(name, "no-"); ok {
			name, on = rest, false
		}
		made := options()[name]
		if made == nil && strings.HasPrefix(name, "expand-") {
			return false, &usageError{text: "the shell's own variables do this: leave --expand- out and write \"$name\"", status: StatusUsage, isRefusal: true}
		}
		if made == nil {
			return false, errUnknownOption
		}
		if !on && made.value != valueSwitch {
			return false, errNoReverse
		}
		return self.takeOption(ctx, made, on, "", next)
	}
	for letters := word[1:]; ; {
		if letters == "" {
			if word == "-" {
				return false, errUnknownOption
			}
			return false, nil
		}
		made := letterOptions()[letters[0]]
		if made == nil {
			return false, errUnknownOption
		}
		letters = letters[1:]
		if made.value == valueText || made.value == valueFile {
			return self.takeOption(ctx, made, true, letters, next)
		}
		if _, err := self.takeOption(ctx, made, true, "", nil); err != nil {
			return false, err
		}
	}
}

// Takes an option whose value is joined to it or the next word.
func (self *run) takeOption(ctx context.Context, made *option, on bool, joined string, next *string) (isUsed bool, err error) {
	operation := self.last()
	if made.value == valueNone || made.value == valueSwitch {
		switch {
		case made.isOld:
			self.warn("--%s is deprecated and has no function anymore", made.name)
			return false, nil
		case made.refusal != "" && on:
			return false, &usageError{text: made.refusal, status: StatusUsage, isRefusal: true}
		case made.refusal != "", made.isIdle:
			return false, nil
		case made.name == "next":
			if !operation.hasUrl() {
				self.fail("missing URL before --next")
				return false, errBadUse
			}
			self.operations = append(self.operations, newOperation(self.args.Settings))
			return false, nil
		}
		return false, self.applySwitch(operation, made, on)
	}
	value := joined
	if joined == "" {
		if made.name == "help" {
			category := ""
			if next != nil {
				category = *next
			}
			return false, errShown(helpText(category))
		}
		if made.refusal != "" {
			return false, &usageError{text: made.refusal, status: StatusUsage, isRefusal: true}
		}
		if next == nil {
			return false, errNeedsValue
		}
		value, isUsed = *next, true
	}
	switch {
	case made.refusal != "":
		return false, &usageError{text: made.refusal, status: StatusUsage, isRefusal: true}
	case made.isOld:
		self.warn("--%s is deprecated and has no function anymore", made.name)
		return isUsed, nil
	case made.value == valueFile && 1 < len(value) && value[0] == '-':
		self.warn("The filename argument '%s' looks like a flag.", value)
	case strings.HasPrefix(value, "\u201c"):
		self.warn("The argument '%s' starts with a Unicode quote where maybe an ASCII \" was intended?", value)
	}
	if made.isIdle {
		return isUsed, nil
	}
	if made.name == "help" {
		return false, errShown(helpText(value))
	}
	return isUsed, self.applyValue(ctx, operation, made, value)
}

// Reads a file of options, one on a line, as -K has it: the name with its dashes or without, and the value after spaces, = or
// :, in double quotes where it has spaces.
func (self *run) readConfig(ctx context.Context, name string) error {
	if self.configDepth++; 10 < self.configDepth {
		return self.misuse("a file of options names itself")
	}
	defer func() { self.configDepth-- }()
	lines, err := self.readLines(ctx, name)
	if err != nil {
		self.fail("cannot read config from '%s'%s", name, addedReason(err))
		return errReading
	}
	shownName := name
	if name == "-" {
		shownName = "<stdin>"
	}
	for i, line := range lines {
		word, value, hasValue, isLoose := parseConfigLine(line)
		if isLoose {
			self.warn("%s:%d: warning: '%s' uses unquoted whitespace", shownName, i+1, word)
			self.warn("This may cause side-effects. Consider using double quotes?")
		}
		next := (*string)(nil)
		if hasValue {
			next = &value
		}
		isUsed, err := self.parseOption(ctx, word, next)
		if err == nil && hasValue && value != "" && !isUsed {
			err = errExtraValue
		}
		if asked := (*shown)(nil); errors.As(err, &asked) {
			return err
		}
		if err != nil {
			self.fail("%s:%d: '%s' %s", shownName, i+1, word, err)
			self.fail("cannot read config from '%s'", name)
			return errReading
		}
	}
	return nil
}

func parseConfigLine(line string) (word string, value string, hasValue bool, isLoose bool) {
	isDashed := strings.HasPrefix(line, "-")
	isSeparator := func(b byte) bool { return b == ' ' || b == '\t' || !isDashed && (b == '=' || b == ':') }
	end := 0
	for end < len(line) && !isSeparator(line[end]) {
		end++
	}
	word, rest := line[:end], line[end:]
	for rest != "" && isSeparator(rest[0]) {
		rest = rest[1:]
	}
	if quoted, ok := strings.CutPrefix(rest, "\""); ok {
		return strings.TrimSuffix(word, "\r"), unquoteConfig(quoted), true, false
	}
	end = strings.IndexAny(rest, " \t\r\v\f")
	if end < 0 {
		end = len(rest)
	}
	value = rest[:end]
	after := strings.TrimLeft(rest[end:], " \t\r")
	return strings.TrimSuffix(word, "\r"), value, value != "", after != "" && after[0] != '#'
}

func unquoteConfig(text string) string {
	value := strings.Builder{}
	for i := 0; i < len(text) && text[i] != '"'; i++ {
		b := text[i]
		if b == '\\' {
			if i++; i == len(text) {
				break
			}
			if at := strings.IndexByte("tnrv", text[i]); at != -1 {
				b = "\t\n\r\v"[at]
			} else {
				b = text[i]
			}
		}
		value.WriteByte(b)
	}
	return value.String()
}
