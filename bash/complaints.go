package bash

import (
	"bytes"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/sh/expand"
	"mvdan.cc/sh/v3/syntax"
)

// The interpreter's standard error. What it says itself comes here, one message a write, and goes on in bash's words with
// the place it is about. What a command says goes to the writer below, as plainWriter has it.
type complaints struct {
	script *script
	writer io.Writer
	closer io.Closer
}

func (self *complaints) Read([]byte) (int, error) { return 0, io.EOF }

func (self *complaints) Close() error {
	if self.closer == nil {
		return nil
	}
	return self.closer.Close()
}

func (self *complaints) Write(data []byte) (int, error) {
	if text := self.script.reword(string(data)); text != "" {
		if _, err := io.WriteString(self.writer, text); err != nil {
			return 0, err
		}
	}
	return len(data), nil
}

// The writer a command writes to, without what reads the interpreter's messages.
func plainWriter(writer io.Writer) io.Writer {
	switch inner := writer.(type) {
	case *complaints:
		return plainWriter(inner.writer)
	case *passedOutput:
		return plainWriter(inner.Writer)
	case *doubleOutput:
		return plainWriter(inner.Writer)
	}
	return writer
}

// Says a line of the script's own to its standard error as it is now.
func (self *script) complain(writer io.Writer, text string) {
	_, _ = io.WriteString(plainWriter(writer), text+"\n")
}

// The start of what the interpreter says of a builtin or a declaration, before bash's name for it.
var saidByBuiltin = []string{"declare: ", "typeset: ", "local: ", "export: ", "readonly: ", "unset: ", "alias: ", "eval: ", "mapfile: ", "wait: ", "source: "}

// What ends or stands in a message about an expansion that bash words the same.
var saidAlike = []string{": readonly variable", ": invalid indirect expansion", ": invalid variable name", "cannot assign in this way", "bad array subscript", "not a valid identifier",
	"must use subscript when assigning associative array", "circular name reference", "would exceed", "cannot convert ", "invalid variable name for name reference"}

func (self *script) reword(text string) string {
	if heard := self.capture.Load(); heard != nil {
		heard.WriteString(text)
		return ""
	}
	line := strings.TrimSuffix(text, "\n")
	if strings.Contains(line, saidMark) {
		return ""
	}
	if strings.HasPrefix(line, "+ ") {
		return self.traced(line[2:])
	}
	if self.silent.Load() != 0 && strings.Contains(line, "would exceed") {
		// how a builtin of ours ends the line of commands. See script.discard
		return ""
	}
	made := self.place()
	before := made.before()
	switch {
	case strings.HasSuffix(line, ": unbound variable"):
		self.unset.Store(true)
		name := strings.TrimSuffix(line, ": unbound variable")
		return before + unboundName(made, name) + ": unbound variable\n"
	case strings.HasSuffix(line, "is only useful in a loop"):
		name, _, _ := strings.Cut(line, " ")
		return before + name + ": only meaningful in a `for', `while', or `until' loop\n"
	case strings.HasPrefix(line, "return: can only be done"):
		self.refused.Store(true)
		return before + "return: can only `return' from a function or sourced script\n"
	case line == "negative array index":
		return before + indexedName(made) + ": bad array subscript\n"
	}
	if text := self.arithmeticWords(line, made); text != "" {
		return before + text + "\n"
	}
	for _, start := range saidByBuiltin {
		if strings.HasPrefix(line, start) {
			return before + line + "\n"
		}
	}
	for _, part := range saidAlike {
		if strings.Contains(line, part) {
			return before + line + "\n"
		}
	}
	if name, message, ok := strings.Cut(line, ": "); ok {
		if operator, ok := requiredBy(made, name); ok {
			self.unset.Store(true)
			if message == "" {
				message = "parameter not set"
				if operator == syntax.ErrorUnsetOrNull {
					message = "parameter null or not set"
				}
			}
			return before + complaintName(name) + ": " + message + "\n"
		}
	}
	return text
}

// A variable's name as its script has it.
func complaintName(name string) string {
	for shown, own := range parameterNames {
		if own == name {
			return shown
		}
	}
	return name
}

// The parameters of a place whose name is name.
func parametersOf(made *note, visit func(parameter *syntax.ParamExp) bool) {
	if made.node == nil {
		return
	}
	found := false
	syntax.Walk(made.node, func(node syntax.Node) bool {
		if parameter, ok := node.(*syntax.ParamExp); ok && !found && parameter.Param != nil {
			found = visit(parameter)
		}
		return !found
	})
}

// $1 as bash names it, and a[5] with its subscript.
func unboundName(made *note, name string) string {
	if isDigits(name) {
		return "$" + name
	}
	shown := complaintName(name)
	parametersOf(made, func(parameter *syntax.ParamExp) bool {
		if parameter.Param.Value != name || parameter.Index == nil {
			return false
		}
		out := &strings.Builder{}
		if syntax.NewPrinter().Print(out, &syntax.ParamExp{Param: parameter.Param, Index: parameter.Index}) == nil {
			shown = strings.TrimSuffix(strings.TrimPrefix(out.String(), "${"), "}")
		}
		return true
	})
	return shown
}

func indexedName(made *note) string {
	name := ""
	parametersOf(made, func(parameter *syntax.ParamExp) bool {
		if parameter.Index != nil {
			name = parameter.Param.Value
		}
		return name != ""
	})
	return name
}

// Whether a place has ${name:?message}, and which of its two forms.
func requiredBy(made *note, name string) (operator syntax.ParExpOperator, ok bool) {
	parametersOf(made, func(parameter *syntax.ParamExp) bool {
		if parameter.Param.Value == name && parameter.Exp != nil && (parameter.Exp.Op == syntax.ErrorUnset || parameter.Exp.Op == syntax.ErrorUnsetOrNull) {
			operator, ok = parameter.Exp.Op, true
		}
		return ok
	})
	return operator, ok
}

// A mistake in an expression that the interpreter found, with the part of it that bash shows.
func (self *script) arithmeticWords(line string, made *note) string {
	command, expression := "", made.text
	for _, one := range []string{"((: ", "let: "} {
		if rest, ok := strings.CutPrefix(made.text, one); ok {
			command, expression = one, rest
		}
	}
	judge := func(text string) string {
		_, err := (&arithmetic{get: func(string) (string, bool) { return "", false }}).evaluate(text)
		if err == nil {
			return ""
		}
		return err.Error()
	}
	for _, one := range [][2]string{{"division by zero", "division by 0"}, {"exponent less than 0", "exponent less than 0"}, {"attempted assignment to non-variable", "attempted assignment to non-variable"}} {
		if line != one[0] {
			continue
		}
		if said := judge(expression); strings.Contains(said, one[1]) {
			return command + said
		}
		token := expression
		if at := strings.LastIndexAny(expression, "/%"); 0 <= at {
			token = strings.TrimLeft(expression[at+1:], " ")
		}
		return command + strings.TrimLeft(expression, " ") + ": " + one[1] + " (error token is \"" + token + "\")"
	}
	for _, ending := range []string{": value too great for base", ": expression recursion level exceeded", ": arithmetic syntax error in expression", ": arithmetic syntax error: operand expected"} {
		value, ok := strings.CutSuffix(line, ending)
		if !ok {
			continue
		}
		if said := judge(value); said != "" {
			return command + said
		}
		return command + value + ending + " (error token is \"" + value + "\")"
	}
	return ""
}

var ownDevices = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile("\\$\\{" + shellLinesName + "\\[.*?\\)\\]\\}|\\$\\(\\s*<\\s*'\x01n[^']*'\\s*\\) ?|\\$\\(\\s*<\\s*'\x01[^']*'\"?|\"\\)")
})

// A line of set -x in bash's quotes, without what this package put into the script.
func (self *script) traced(line string) string {
	if self.silent.Load() != 0 || strings.HasPrefix(line, "'"+hiddenMark) || strings.HasPrefix(line, "$'"+hiddenMark) || strings.HasPrefix(line, `$'\x01`) || strings.HasPrefix(line, shellPrivateName) || strings.HasPrefix(line, "'"+checkSavedName) {
		return ""
	}
	prompt := self.tracePrompt()
	if strings.HasPrefix(line, "for ") || strings.HasPrefix(line, "case ") {
		return prompt + ownDevices().ReplaceAllString(line, "") + "\n"
	}
	words := []string{}
	for word, err := range syntax.NewParser(syntax.Variant(syntax.LangBash)).WordsSeq(strings.NewReader(line + "\n")) {
		if err != nil {
			return prompt + line + "\n"
		}
		value, err := expand.Literal(nil, word)
		if err != nil {
			return prompt + line + "\n"
		}
		if first, ok := word.Parts[0].(*syntax.Lit); ok && len(words) == 0 {
			if name, _, ok := strings.Cut(first.Value, "="); ok && isVariableName(name) {
				if value = strings.TrimPrefix(value, name+"="); value != "" {
					value = traceWord(value)
				}
				words = append(words, name+"="+value)
				continue
			}
		}
		words = append(words, traceWord(value))
	}
	return prompt + strings.Join(words, " ") + "\n"
}

func (self *script) tracePrompt() string {
	prompt := "+ "
	if one := self.prompt.Load(); one != nil {
		prompt = *one
	}
	if prompt == "" {
		return ""
	}
	return strings.Repeat(prompt[:1], int(self.level.Load())) + prompt
}

// A word as set -x shows it.
func traceWord(word string) string {
	switch {
	case word == "":
		return "''"
	case strings.ContainsAny(word, " \t\n'\"\\|&;()<>!{}*[?]^$`") || strings.HasPrefix(word, "~") || strings.HasPrefix(word, "#"):
		return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
	case slices.ContainsFunc([]byte(word), func(c byte) bool { return c < 0x20 || 0x7e < c }):
		return quoteAnsi(word, true)
	}
	return word
}

// Whether a writer is what collects the output of $(...).
func isSubstitution(writer io.Writer) bool {
	kind := reflect.TypeOf(writer)
	return kind != nil && kind.Kind() == reflect.Pointer && kind.Elem().Name() == "cmdSubstWriter"
}

// The output of $(...), where bash says once that it leaves out the bytes that are 0.
type nullWatch struct {
	script *script
	writer io.Writer
	stderr io.Writer
}

func (self *nullWatch) Write(data []byte) (int, error) {
	if bytes.IndexByte(data, 0) >= 0 && self.script.substitution.Swap(self.writer) != any(self.writer) {
		self.script.complain(self.stderr, self.script.place().before()+"warning: command substitution: ignored null byte in input")
	}
	return self.writer.Write(data)
}
