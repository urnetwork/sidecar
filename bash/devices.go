package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/pattern"
	"mvdan.cc/sh/v3/syntax"
)

// The variables of a shell that its script doesn't see, which a subshell has of its own as it has every variable.
const (
	shellPidName    = "BASH_UR_PID"
	shellParentName = "BASH_UR_PARENT"
	// What $- answers.
	shellFlagsName = "BASH_UR_FLAGS"
	// The options of shopt that the interpreter doesn't know, with a space around each.
	shellOptionsName = "BASH_UR_OPTIONS"
	// What a trap runs, by its signal's name after this.
	shellTrapName = "BASH_UR_TRAP_"
	// The folders of pushd below the one the shell is in.
	shellFoldersName = "BASH_UR_FOLDERS"
	// Words that fieldsWord made, by their note.
	shellFieldsName = "BASH_UR_FIELDS_"
	// How many functions are around the command.
	shellDepthName = "BASH_UR_DEPTH"
	// The umask, once the script has said one.
	shellMaskName = "BASH_UR_MASK"
	// As many ends of lines as the index says.
	shellLinesName   = "BASH_UR_LINES"
	shellPrivateName = "BASH_UR_"
)

func (self *script) addNote(made *note) int {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	self.notes = append(self.notes, made)
	return len(self.notes) - 1
}

func (self *script) noteAt(number int) *note {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	if number < 0 || len(self.notes) <= number {
		return &note{source: self.name, line: 1, typed: self.typed}
	}
	return self.notes[number]
}

func (self *script) setPlace(made *note) { self.current.Store(made) }

// Where the script is, as far as it has said.
func (self *script) place() *note {
	if made := self.current.Load(); made != nil {
		return made
	}
	return &note{source: self.name, line: 1, typed: self.typed}
}

// What bash says before a message about a place: what is run, and the line.
func (self *note) before() string {
	if self.typed {
		return self.source + ": "
	}
	return fmt.Sprintf("%s: line %d: ", self.source, self.line)
}

// The value of a device, which the interpreter copies into the word around it.
type deviceValue struct {
	text string
}

func (self *deviceValue) Read(data []byte) (int, error) {
	if self.text == "" {
		return 0, io.EOF
	}
	count := copy(data, self.text)
	self.text = self.text[count:]
	return count, nil
}

func (self *deviceValue) WriteTo(writer io.Writer) (int64, error) {
	if self.text == "" {
		return 0, nil
	}
	count, err := io.WriteString(writer, self.text)
	return int64(count), err
}

func (*deviceValue) Write([]byte) (int, error) { return 0, fs.ErrPermission }

func (*deviceValue) Close() error { return nil }

var emptyValue = &deviceValue{}

// An error that ends the line of commands that is run, as bash's do within an expansion. The interpreter has such an
// error of its own, which nothing but an expansion of its own makes.
type discardingError struct {
	text   string
	within error
}

func (self *discardingError) Error() string { return self.text }

func (self *discardingError) Unwrap() error { return self.within }

var interpreterFatal = sync.OnceValue(func() error {
	_, err := expand.Literal(&expand.Config{}, &syntax.Word{Parts: []syntax.WordPart{&syntax.ParamExp{Excl: true, Param: &syntax.Lit{Value: "x"}}}})
	return err
})

// Answers a device's error, whose text the script has said already. exits ends the shell and not only the line.
func (self *script) deviceError(text string, exits bool) error {
	err := error(&discardingError{text: saidMark, within: interpreterFatal()})
	if exits {
		self.unset.Store(true)
		err = expand.UnsetParameterError{Node: &syntax.ParamExp{Param: &syntax.Lit{Value: saidMark}}, Message: ""}
	}
	return &fs.PathError{Op: "open", Path: saidMark, Err: err}
}

// Stands in the text of an error that was said already. See complaints.Write.
const saidMark = "\x01said"

// How many ends of lines a value may have at its end, which the interpreter would take off.
const maxLineEnds = 255

var lineEndTexts = sync.OnceValue(func() []string {
	made := []string{}
	for count := range maxLineEnds + 1 {
		made = append(made, strings.Repeat("\n", count))
	}
	return made
})

// Answers how many ends of lines are at the end of a device's value. A device that can be asked only once is asked by
// keeps, which answers the value itself, and for an empty text then what it kept.
func (self *script) lineEnds(ctx context.Context, handler interp.HandlerContext, made *note, keeps bool, number string, text string) (io.ReadWriteCloser, error) {
	if text == "" {
		self.noteLock.Lock()
		defer self.noteLock.Unlock()
		count := self.noteLineEnds[made]
		delete(self.noteLineEnds, made)
		return &deviceValue{text: strconv.Itoa(count)}, nil
	}
	answer, err := self.device(ctx, hiddenMark+text[:1]+number+":"+text[1:])
	value, ok := answer.(*deviceValue)
	if err != nil || !ok {
		return answer, err
	}
	count := len(value.text) - len(strings.TrimRight(value.text, "\n"))
	if maxLineEnds < count {
		said := fmt.Sprintf("a value that ends in more than %d empty lines isn't supported here", maxLineEnds)
		self.complain(handler.Stderr, made.before()+said)
		return nil, self.deviceError(said, false)
	}
	if !keeps {
		return &deviceValue{text: strconv.Itoa(count)}, nil
	}
	if count != 0 {
		self.noteLock.Lock()
		defer self.noteLock.Unlock()
		if self.noteLineEnds == nil {
			self.noteLineEnds = map[*note]int{}
		}
		self.noteLineEnds[made] = count
	}
	return value, nil
}

// The value of a device by its word: "\x01", a letter, a note's number, ":" and its text.
func (self *script) device(ctx context.Context, word string) (io.ReadWriteCloser, error) {
	letter := word[1]
	number, text, _ := strings.Cut(word[2:], ":")
	at, _ := strconv.Atoi(number)
	made := self.noteAt(at)
	self.setPlace(made)
	if letter == 'n' {
		return emptyValue, nil
	}
	handler := interp.HandlerCtx(ctx)
	complain := func(said string, exits bool) (io.ReadWriteCloser, error) {
		self.complain(handler.Stderr, made.before()+said)
		return nil, self.deviceError(said, exits)
	}
	value := func(text string) (io.ReadWriteCloser, error) { return &deviceValue{text: text}, nil }
	switch letter {
	case 'k', 'K':
		return self.lineEnds(ctx, handler, made, letter == 'K', number, text)
	case 'a':
		result, err := self.arithmetic(handler.Env, nil).evaluate(text)
		if err != nil {
			mistake := (*arithmeticError)(nil)
			return complain(err.Error(), errors.As(err, &mistake) && mistake.unbound)
		}
		return value(strconv.FormatInt(result, 10))
	case 'b':
		// what bash calls a bad substitution
		return complain("${"+text+"}: bad substitution", strings.Contains(text, "@"))
	case 'c':
		return value(self.folded(handler.Env, text))
	case 'i':
		name, subscript, _ := strings.Cut(text, "\x02")
		index, err := self.arithmetic(handler.Env, nil).evaluate(subscript)
		if err != nil {
			return complain(err.Error(), false)
		}
		_, variable := handler.Env.Get(name).Resolve(handler.Env)
		element, ok := elementOf(variable, index)
		if !ok {
			// said, and the command goes on without a value
			self.complain(handler.Stderr, made.before()+name+": bad array subscript")
		}
		return value(element)
	case 'l':
		if !self.isBytes(handler.Env) {
			return value(strconv.Itoa(utf8.RuneCountInString(text)))
		}
		return value(strconv.Itoa(len(text)))
	case 's':
		return self.slice(handler, text, complain)
	case 'q':
		if text == "" {
			return emptyValue, nil
		}
		return value(quoteValue(text[1:]))
	case 'A':
		return value(assignedText(text, handler.Env.Get(text)))
	case 'U', 'L', 'u', 'o', 't':
		return value(recased(letter, text, self.isBytes(handler.Env)))
	case '#':
		parts := strings.SplitN(text, "\x02", 3)
		return value(removeMatch(ctx, parts[2], self.untagged(parts[1]), parts[0], self.extended))
	case '/', '%':
		parts := strings.SplitN(text, "\x02", 3)
		return value(self.replaceMatch(ctx, parts[2], self.untagged(parts[0]), parts[1], letter == '%', self.uses.patterns && self.hasOption(handler.Env, "nocasematch")))
	case 'j':
		return value(strings.Join(splitFields([]taggedPart{{text: text, open: true}}, fieldSeparators(handler.Env)), " "))
	case '?':
		return value(strconv.Itoa(int(self.substituted.Load())))
	case '~':
		folders := append([]string{handler.Dir}, folderStack(handler.Env)...)
		number, _ := strconv.Atoi(strings.TrimLeft(text, "+-"))
		if strings.HasPrefix(text, "-") {
			number = len(folders) - 1 - number
		}
		if number < 0 || len(folders) <= number {
			return value("~" + text)
		}
		return value(folders[number])
	}
	return emptyValue, nil
}

// Bash's arithmetic over a shell's variables. ctx is that of a command, which alone can set one, nil for none.
func (self *script) arithmetic(environ expand.Environ, ctx context.Context) *arithmetic {
	made := &arithmetic{strict: strings.Contains(environ.Get(shellFlagsName).String(), "u")}
	made.get = func(name string) (string, bool) {
		base, subscript, indexed := strings.Cut(name, "[")
		switch base {
		case "RANDOM":
			return strconv.Itoa(randomNumber()), true
		case "LINENO":
			return strconv.Itoa(int(self.place().line)), true
		}
		_, variable := environ.Get(base).Resolve(environ)
		if !indexed {
			switch variable.Kind {
			case expand.Indexed:
				value, ok := elementOf(variable, 0)
				return value, ok
			case expand.Associative:
				value, ok := variable.Map["0"]
				return value, ok
			}
			return variable.String(), variable.IsSet()
		}
		subscript = strings.TrimSuffix(subscript, "]")
		if variable.Kind == expand.Associative {
			value, ok := variable.Map[strings.Trim(subscript, `"'`)]
			return value, ok
		}
		index := made.expression(subscript)
		if variable.Kind != expand.Indexed {
			return variable.String(), variable.IsSet() && index == 0
		}
		return elementOf(variable, index)
	}
	if ctx != nil {
		made.set = func(name string, value string) {
			if self.assign(ctx, name, value) != nil {
				panic(&arithmeticError{})
			}
			environ = interp.HandlerCtx(ctx).Env
		}
	}
	return made
}

// The element of an array at an index, a negative one from its end.
func elementOf(variable expand.Variable, index int64) (string, bool) {
	if index < 0 {
		index += int64(len(variable.List))
		if 0 < len(variable.Indexes) {
			index += int64(variable.Indexes[len(variable.Indexes)-1] + 1 - len(variable.List))
		}
	}
	if variable.Indexes != nil {
		for i, one := range variable.Indexes {
			if int64(one) == index {
				return variable.List[i], true
			}
		}
		return "", false
	}
	if index < 0 || int64(len(variable.List)) <= index {
		return "", false
	}
	return variable.List[index], true
}

func (self *script) hasOption(environ expand.Environ, name string) bool {
	return strings.Contains(environ.Get(shellOptionsName).String(), " "+name+" ")
}

// Whether each byte is a character for the shell now, which a script may change by LC_ALL.
func (self *script) isBytes(environ expand.Environ) bool {
	if !self.uses.locale {
		return self.bytes
	}
	return isByteEnvironment(environ)
}

// A text or a pattern as case and [[ ]] hold them together: in small letters where nocasematch says so, and in a locale
// of bytes with a character for each byte. A line's end is another character, since a substitution would lose the last.
func (self *script) folded(environ expand.Environ, text string) string {
	if self.uses.patterns && self.hasOption(environ, "nocasematch") {
		text = strings.ToLower(text)
	}
	if !self.isBytes(environ) {
		return strings.ReplaceAll(text, "\n", "\ue000")
	}
	out := strings.Builder{}
	for i := range len(text) {
		if text[i] == '\n' {
			out.WriteRune('\ue000')
			continue
		}
		out.WriteRune(rune(text[i]))
	}
	return out.String()
}

func recased(letter byte, text string, bytes bool) string {
	change := func(text string, upper bool) string {
		return strings.Map(func(c rune) rune {
			switch {
			case bytes && 0x7f < c:
				return c
			case upper:
				return unicode.ToUpper(c)
			}
			return unicode.ToLower(c)
		}, text)
	}
	first := len(text)
	for i := range text {
		if 0 < i {
			first = i
			break
		}
	}
	switch letter {
	case 'U':
		return change(text, true)
	case 'L':
		return change(text, false)
	case 'u':
		return change(text[:first], true) + text[first:]
	case 'o':
		return change(text[:first], false) + text[first:]
	}
	return strings.Map(func(c rune) rune {
		if unicode.IsUpper(c) {
			return unicode.ToLower(c)
		}
		return unicode.ToUpper(c)
	}, text)
}

// ${value:offset:length}.
func (self *script) slice(handler interp.HandlerContext, text string, complain func(said string, exits bool) (io.ReadWriteCloser, error)) (io.ReadWriteCloser, error) {
	parts := strings.SplitN(text, "\x02", 3)
	value := parts[2]
	characters, bytes := []rune(value), self.isBytes(handler.Env)
	if bytes {
		characters = characters[:0]
		for i := range len(value) {
			characters = append(characters, rune(value[i]))
		}
	}
	numbers := self.arithmetic(handler.Env, nil)
	from, err := numbers.evaluate(parts[0])
	if err != nil {
		return complain(err.Error(), false)
	}
	if from < 0 {
		from += int64(len(characters))
	}
	if from < 0 || int64(len(characters)) < from || value == "" {
		return emptyValue, nil
	}
	end := int64(len(characters))
	if parts[1] != "-" {
		length, err := numbers.evaluate(parts[1])
		if err != nil {
			return complain(err.Error(), false)
		}
		if length < 0 {
			if end += length; end < from {
				return complain(parts[1]+": substring expression < 0", false)
			}
		} else {
			end = min(end, from+length)
		}
	}
	taken := characters[from:end]
	if !bytes {
		return &deviceValue{text: string(taken)}, nil
	}
	out := make([]byte, len(taken))
	for i, c := range taken {
		out[i] = byte(c)
	}
	return &deviceValue{text: string(out)}, nil
}

// A part of a word as preparer.tagged marked it.
type taggedPart struct {
	text string
	// It is split and looked at as a pattern.
	open bool
	// It stands in the script as it is, so that it is never split.
	typed bool
}

func taggedParts(text string) []taggedPart {
	parts := []taggedPart{}
	for _, one := range strings.Split(text, "\x03")[1:] {
		if one == "" {
			continue
		}
		parts = append(parts, taggedPart{text: one[1:], open: one[0] != 'q', typed: one[0] == 'p'})
	}
	return parts
}

// A tagged word as a pattern, in which what was quoted means itself.
func (self *script) untagged(text string) string {
	out := strings.Builder{}
	for _, part := range taggedParts(text) {
		if part.open {
			out.WriteString(part.text)
		} else {
			out.WriteString(pattern.QuoteMeta(part.text, 0))
		}
	}
	return out.String()
}

// ${value#pattern} and its like: what is left once the shortest or the longest match is gone from an end.
func removeMatch(ctx context.Context, value string, text string, operator string, extended bool) string {
	mode := patternMode(extended)
	if operator == "#" {
		// each * takes as little as it can, which is the shortest match but for one of several texts
		mode |= pattern.Shortest
	}
	expression, err := pattern.Regexp(text, mode)
	if negated := (*pattern.NegExtGlobError)(nil); errors.As(err, &negated) {
		return removeNegated(ctx, value, text, operator)
	}
	if err != nil {
		return value
	}
	expression = "(?:" + expression + ")"
	switch operator {
	case "#", "##":
		expression = "^" + expression
	case "%":
		// as much as can be is kept before it
		expression = "^(?s:.*)()" + expression + "$"
	default:
		expression += "$"
	}
	compiled, err := regexp.Compile(expression)
	if err != nil {
		return value
	}
	if operator == "##" {
		compiled.Longest()
	}
	found := compiled.FindStringSubmatchIndex(value)
	switch {
	case found == nil:
		return value
	case operator == "##" || operator == "#" && !strings.ContainsAny(text, "|"):
		return value[found[1]:]
	case operator == "%":
		return value[:found[2]]
	case operator == "%%":
		return value[:found[0]]
	}
	entire, err := regexp.Compile(expression + "$")
	for at := range value[:found[1]] {
		if err != nil || ctx.Err() != nil {
			break
		}
		if entire.MatchString(value[:at]) {
			return value[at:]
		}
	}
	return value[found[1]:]
}

// The operators as +(a) are there once shopt has turned them on.
func patternMode(extended bool) pattern.Mode {
	if extended {
		return pattern.ExtendedOperators
	}
	return 0
}

// removeMatch for a pattern with !(...), which is tried at each place.
func removeNegated(ctx context.Context, value string, text string, operator string) string {
	matches, err := nameMatcher(text)
	if err != nil {
		return value
	}
	places := []int{}
	for at := range value {
		places = append(places, at)
	}
	places = append(places, len(value))
	if operator == "##" || operator == "%" {
		slices.Reverse(places)
	}
	for _, at := range places {
		if ctx.Err() != nil {
			break
		}
		if operator[0] == '#' && matches(value[:at]) {
			return value[at:]
		}
		if operator[0] == '%' && matches(value[at:]) {
			return value[:at]
		}
	}
	return value
}

// ${value/pattern/with}, in which an unquoted & of with is what the pattern matched.
func (self *script) replaceMatch(ctx context.Context, value string, text string, with string, all bool, folds bool) string {
	anchor := byte(0)
	if !all && text != "" && (text[0] == '#' || text[0] == '%') {
		anchor, text = text[0], text[1:]
	}
	if text == "" && anchor == 0 {
		return value
	}
	expression, err := pattern.Regexp(text, patternMode(self.extended))
	if negated := (*pattern.NegExtGlobError)(nil); errors.As(err, &negated) {
		return replaceNegated(ctx, value, text, anchor, all, func(matched string) string { return replacement(with, matched) })
	}
	if err != nil {
		return value
	}
	if folds {
		expression = "(?i:" + expression + ")"
	}
	switch anchor {
	case '#':
		expression = "^(?:" + expression + ")"
	case '%':
		expression = "(?:" + expression + ")$"
	}
	compiled, err := regexp.Compile(expression)
	if err != nil {
		return value
	}
	compiled.Longest()
	replace := func(matched string) string { return replacement(with, matched) }
	if all {
		return compiled.ReplaceAllStringFunc(value, replace)
	}
	if found := compiled.FindStringIndex(value); found != nil {
		return value[:found[0]] + replace(value[found[0]:found[1]]) + value[found[1]:]
	}
	return value
}

// What stands in the place of a match, by the tagged text after the second slash.
func replacement(with string, matched string) string {
	out := strings.Builder{}
	for _, part := range taggedParts(with) {
		if !part.open {
			out.WriteString(part.text)
			continue
		}
		for i := 0; i < len(part.text); i++ {
			switch c := part.text[i]; {
			case c == '\\' && i+1 < len(part.text) && (part.typed || part.text[i+1] == '&' || part.text[i+1] == '\\'):
				i += 1
				out.WriteByte(part.text[i])
			case c == '&':
				out.WriteString(matched)
			default:
				out.WriteByte(c)
			}
		}
	}
	return out.String()
}

// replaceMatch for a pattern with !(...), which is tried at each place, the longest text first.
func replaceNegated(ctx context.Context, value string, text string, anchor byte, all bool, replace func(matched string) string) string {
	matches, err := nameMatcher(text)
	if err != nil {
		return value
	}
	out, at := strings.Builder{}, 0
	for ctx.Err() == nil {
		end := len(value)
		for at < end && !matches(value[at:end]) {
			if end -= 1; anchor == '%' || ctx.Err() != nil {
				end = at
			}
		}
		isMatch := at < end || value == "" && matches("")
		if isMatch {
			out.WriteString(replace(value[at:end]))
			at = end
		}
		if at == len(value) || isMatch && !all || anchor == '#' {
			break
		}
		if !isMatch {
			_, size := utf8.DecodeRuneInString(value[at:])
			out.WriteString(value[at : at+size])
			at += size
		}
	}
	return out.String() + value[at:]
}

// A value as ${x@Q} and set write it.
func quoteValue(text string) string {
	for i := range len(text) {
		if text[i] < 0x20 || text[i] == 0x7f {
			return quoteAnsi(text, false)
		}
	}
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// A value as declare -p writes it.
func quoteDouble(text string) string {
	for i := range len(text) {
		if text[i] < 0x20 && text[i] != '\n' && text[i] != '\t' || text[i] == 0x7f {
			return quoteAnsi(text, false)
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(text) + `"`
}

// $'...'. bytes says that a byte above 0x7f is written as its number too.
func quoteAnsi(text string, bytes bool) string {
	out := strings.Builder{}
	out.WriteString("$'")
	for i := range len(text) {
		c := text[i]
		if at := strings.IndexByte("\a\b\x1b\f\n\r\t\v\\'", c); 0 <= at {
			out.WriteByte('\\')
			out.WriteByte(`abEfnrtv\'`[at])
			continue
		}
		if c < 0x20 || c == 0x7f || bytes && 0x7f < c {
			fmt.Fprintf(&out, `\%03o`, c)
			continue
		}
		out.WriteByte(c)
	}
	out.WriteString("'")
	return out.String()
}

func attributes(variable expand.Variable) string {
	flags := ""
	switch variable.Kind {
	case expand.Indexed:
		flags += "a"
	case expand.Associative:
		flags += "A"
	case expand.NameRef:
		flags += "n"
	}
	if variable.ReadOnly {
		flags += "r"
	}
	if variable.Exported {
		flags += "x"
	}
	return flags
}

// ${x@A}: what would set the variable again.
func assignedText(name string, variable expand.Variable) string {
	flags := attributes(variable)
	switch {
	case variable.IsSet() && (variable.Kind == expand.Indexed || variable.Kind == expand.Associative):
		return "declare -" + flags + " " + name + "=" + listText(variable)
	case !variable.IsSet() && flags == "":
		return ""
	case !variable.IsSet():
		return "declare -" + flags + " " + name
	case flags == "":
		return name + "=" + quoteValue(variable.String())
	}
	return "declare -" + flags + " " + name + "=" + quoteValue(variable.String())
}

// IFS, which is a space, a tab and a line's end where it is unset.
func fieldSeparators(environ expand.Environ) string {
	if variable := environ.Get("IFS"); variable.IsSet() {
		return variable.String()
	}
	return " \t\n"
}

// Words as bash splits what is expanded without quotes: spaces of IFS around a word go, and each other character of it
// ends one, so that two in a row have an empty word between them.
func splitFields(parts []taggedPart, separators string) []string {
	words := []string{}
	for _, field := range splitTagged(parts, separators) {
		text := ""
		for _, part := range field {
			text += part.text
		}
		words = append(words, text)
	}
	return words
}

func splitTagged(parts []taggedPart, separators string) [][]taggedPart {
	fields, field := [][]taggedPart{}, []taggedPart{}
	// begun says that a word is there though it may be empty
	begun := false
	end := func() {
		fields = append(fields, field)
		field, begun = []taggedPart{}, false
	}
	isSpace := func(c byte) bool { return strings.IndexByte(" \t\n", c) >= 0 }
	for _, part := range parts {
		if part.typed || !part.open && part.text != "" || separators == "" && part.text != "" {
			field, begun = append(field, part), true
			continue
		}
		if !part.open {
			field, begun = append(field, part), true
			continue
		}
		for rest := part.text; rest != ""; {
			at := strings.IndexAny(rest, separators)
			if at < 0 {
				field, begun = append(field, taggedPart{text: rest, open: true}), true
				break
			}
			if 0 < at {
				field, begun = append(field, taggedPart{text: rest[:at], open: true}), true
			}
			// one separator, with the spaces around it
			spaces, others := 0, 0
			for at < len(rest) && strings.IndexByte(separators, rest[at]) >= 0 {
				if !isSpace(rest[at]) {
					if others == 1 {
						break
					}
					others += 1
				} else {
					spaces += 1
				}
				at += 1
			}
			if begun || 0 < others {
				end()
			}
			rest = rest[at:]
		}
	}
	if begun {
		end()
	}
	return fields
}

// The words that a tagged word becomes: split, and each that is a pattern as the names it matches.
func (self *script) fields(ctx context.Context, environ expand.Environ, dir string, text string) (words []string, unmatched string, err error) {
	for _, field := range splitTagged(taggedParts(text), fieldSeparators(environ)) {
		plain, glob, open := "", "", false
		for _, part := range field {
			value := part.text
			if part.open {
				glob += value
				open = open || strings.ContainsAny(value, "*?[") || self.extended && strings.Contains(value, "(")
				if part.typed {
					value = unescaped(value)
				}
			} else {
				glob += pattern.QuoteMeta(value, 0)
			}
			plain += value
		}
		if !open || strings.Contains(environ.Get(shellFlagsName).String(), "f") {
			words = append(words, plain)
			continue
		}
		matches, err := self.glob(ctx, environ, dir, glob)
		if err != nil {
			return nil, "", err
		}
		switch {
		case 0 < len(matches):
			words = append(words, matches...)
		case self.hasOption(environ, "failglob"):
			return nil, plain, nil
		case self.nullGlob:
		default:
			words = append(words, plain)
		}
	}
	return words, "", nil
}

// The names that a pattern matches, sorted. One that begins with a dot has to be asked for.
func (self *script) glob(ctx context.Context, environ expand.Environ, dir string, text string) ([]string, error) {
	parts, found := strings.Split(text, "/"), []string{""}
	if strings.HasPrefix(text, "/") {
		found, parts = []string{"/"}, parts[1:]
	}
	for i, part := range parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		last := i == len(parts)-1
		next := []string{}
		if !pattern.HasMeta(part, pattern.ExtendedOperators) && !strings.Contains(part, "(") {
			for _, before := range found {
				name := before + unescaped(part)
				if last && part == "" {
					next = append(next, name)
					continue
				}
				info, err := self.files.Lstat(ctx, wholeName(dir, name))
				if err != nil || !last && !info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
					continue
				}
				if !last {
					name += "/"
				}
				next = append(next, name)
			}
			found = next
			continue
		}
		matches, err := nameMatcher(part)
		if err != nil {
			return nil, nil
		}
		for _, before := range found {
			entries, err := self.files.ReadDir(ctx, wholeName(dir, before))
			if err != nil {
				continue
			}
			for _, entry := range entries {
				name := entry.Name()
				if strings.HasPrefix(name, ".") && !strings.HasPrefix(part, ".") && !strings.HasPrefix(part, `\.`) && !self.dotGlob || !matches(name) {
					continue
				}
				if !last {
					info, err := self.files.Stat(ctx, wholeName(dir, before+name))
					if err != nil || !info.IsDir() {
						continue
					}
					name += "/"
				}
				next = append(next, before+name)
			}
		}
		found = next
	}
	if ignored := environ.Get("GLOBIGNORE").String(); ignored != "" {
		kept := []string{}
		for _, name := range found {
			drops := false
			for _, one := range strings.Split(ignored, ":") {
				matches, err := nameMatcher(one)
				drops = drops || err == nil && matches(name)
			}
			if !drops {
				kept = append(kept, name)
			}
		}
		found = kept
	}
	return found, nil
}

func wholeName(dir string, name string) string {
	if strings.HasPrefix(name, "/") {
		return path.Clean(name)
	}
	return path.Join(dir, name)
}

// Whether a name is one of a pattern's, with bash's extended operators. Of !(a|b) there may be one.
func nameMatcher(text string) (func(name string) bool, error) {
	mode := pattern.ExtendedOperators | pattern.EntireString
	expression, err := pattern.Regexp(text, mode)
	if negated := (*pattern.NegExtGlobError)(nil); errors.As(err, &negated) && len(negated.Groups) == 1 {
		group := negated.Groups[0]
		inner, err := pattern.Regexp("@("+text[group.Start+2:group.End-1]+")", mode)
		if err != nil {
			return nil, err
		}
		around, err := pattern.Regexp(text[:group.Start]+"*"+text[group.End:], mode)
		if err != nil {
			return nil, err
		}
		innerCompiled, err := regexp.Compile(inner)
		if err != nil {
			return nil, err
		}
		aroundCompiled, err := regexp.Compile(around)
		if err != nil {
			return nil, err
		}
		before, after := unescaped(text[:group.Start]), unescaped(text[group.End:])
		return func(name string) bool {
			if !aroundCompiled.MatchString(name) {
				return false
			}
			middle := strings.TrimSuffix(strings.TrimPrefix(name, before), after)
			return !innerCompiled.MatchString(middle)
		}, nil
	}
	if err != nil {
		return nil, err
	}
	compiled, err := regexp.Compile(expression)
	if err != nil {
		return nil, err
	}
	return compiled.MatchString, nil
}
