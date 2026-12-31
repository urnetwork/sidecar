package bash

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// One script of a run: the one it was given, or a file or text that one runs. Its lines run one after another, as bash
// has it: a line that bash doesn't take is said when it is reached, and what stands before it has run.
//
// The interpreter runs the commands of a pipeline and those in the background at the same time, so what they share here
// has a lock or is atomic.
type script struct {
	*shell
	// What its messages begin with, and its $0.
	name string
	// It was given as the words of a command, as with bash -c, and not as a file.
	fromWords bool
	// How many scripts are around it.
	depth int
	// Its text is the caller's: what the run was given, or their words for bash -c, and no file's that it runs. What a file that
	// it read with source runs can't be told from it, so nothing is its own from then on.
	fromCaller bool
	hasSourced atomic.Bool
	// Its own standard error, for what is said after a command's is gone.
	stderr io.Writer
	// Its own standard input as the interpreter has it, to tell a pipe's from it.
	ownInput io.Reader
	// What that reads, where it only stands for it.
	ownReader io.Reader
	runner    *interp.Runner
	streams   streamTable
	// The >(…) of it that still run.
	outwardPipes outwardPipes

	// How its text is read: what it uses, and what shopt changed for the lines that follow.
	uses                        scriptUsage
	extended, nullGlob, dotGlob bool
	// The locale is one of bytes, as LC_ALL=C says.
	bytes bool
	// Names that declare gave an attribute the interpreter doesn't know.
	integers, uppers, lowers map[string]bool
	// What is said before a line of commands runs.
	warnings []string
	// Its text is its own input, which its commands read on from where it is.
	fromInput bool
	// A person types it (session.go): what is said of a line names no line, and a mistake ends only the line it is in.
	typed bool

	noteLock sync.Mutex
	notes    []*note
	// What the interpreter's inputs really are, by the files that stand for them. See streams.go.
	realInputs map[any]io.Reader
	// When the commands began whose time is taken, by their note.
	noteStarts map[string][]time.Time
	// What the last value of a place had at its end. See lineEnds.
	noteLineEnds  map[*note]int
	nameFunctions map[string]*note
	texts         map[string]string
	pipeStatuses  map[string]map[int]int
	loopStatuses  map[string]loopStatus
	// What the words of a command came to that may read the file it writes, by its note, and the redirections of those that
	// run, by theirs.
	readings         map[int]*reading
	readRedirections map[uint]*readRedirection
	getopts          getoptsPlace
	seconds          secondsBase

	// The place the script is at.
	current atomic.Pointer[note]
	// An expansion failed that ends the shell, whose status is then 127 for the words of a command.
	unset atomic.Bool
	// A shell of it ended at a pipe that nobody read.
	endedUnread atomic.Bool
	// return was refused, since nothing is around it to return from.
	refused atomic.Bool
	// A trap runs, within which none runs. trapStatus is one more than what it ended the shell with, 0 for not.
	inTrap     atomic.Bool
	trapStatus atomic.Int32
	// The output of the last $(...) that had a byte 0.
	substitution atomic.Value
	// One more than what a trap of ERR ended the script with, 0 for not.
	exitStatus atomic.Int32
	// How many files source has begun and not ended.
	sourceCount atomic.Int32
	// Hears what the interpreter says, instead of the person.
	capture atomic.Pointer[strings.Builder]
	// Above 0 while the interpreter does something for this package, which set -x doesn't show.
	silent atomic.Int32
	// The status of the last substitution, and of a command within a line for the traps.
	substituted atomic.Int32
	executed    atomic.Int64
	// Of those, the ones that the script itself names.
	named    atomic.Int64
	failedAt atomic.Int64
	// How many commands had run when a pipeline last set PIPESTATUS.
	freshPipeline atomic.Int64
	// set -x: PS4, and how many substitutions are around the command.
	prompt atomic.Pointer[string]
	level  atomic.Int32
	// The process of the script got a signal that ends it.
	killed atomic.Int32
}

// A script's lines of commands that bash reads before it runs any of them.
type scriptLine struct {
	statements []*syntax.Stmt
	warnings   []string
	// Where it stands in the text, to show it for set -v.
	text string
	// The extended patterns of it are only for a shell that has them.
	extends bool
	at      int
}

func newScript(shell *shell, name string, depth int, fromWords bool) *script {
	return &script{shell: shell, name: name, depth: depth, fromWords: fromWords, fromCaller: true, nameFunctions: map[string]*note{}, integers: map[string]bool{}, uppers: map[string]bool{}, lowers: map[string]bool{}}
}

// Whether a command has the script's own input: the same file, or the reader within what the interpreter put around it.
func (self *script) isOwnInput(stdin io.Reader) bool {
	return stdin == self.ownInput || innerReader(stdin) == any(self.ownInput)
}

// The reader within what the interpreter puts around one on a page, or the input itself.
func innerReader(stdin io.Reader) any {
	within := reflect.ValueOf(stdin)
	if within.Kind() != reflect.Struct {
		return stdin
	}
	reader := within.FieldByName("Reader")
	if !reader.IsValid() || !reader.CanInterface() {
		return nil
	}
	return reader.Interface()
}

// The builtins that this package has itself. Turned off, they come to exec as a program does, which can still call the
// interpreter's own.
var ownBuiltins = []string{"alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen", "complete", "compopt", "continue", "dirs", "disown", "echo", "enable", "eval", "exec", "exit",
	"false", "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray", "return", "set", "shift", "shopt",
	"suspend", "test", "[", "times", "trap", "true", "type", "ulimit", "umask", "unalias", "unset", "wait"}

// Makes a reader the script's own input. One that the script around this one reads too isn't copied: each reads on where the
// other ended, and takes no more than it asks for.
func (self *script) takeInput(ctx context.Context, stdin io.Reader) (err error) {
	shared := sharedOf(stdin)
	if _, isFile := stdin.(*os.File); isFile || !copiesOwnInput || shared == nil && self.depth == 0 {
		self.ownInput, err = openOwnInput(ctx, stdin)
		self.ownReader = self.ownInput
		return err
	}
	if shared == nil {
		shared = &sharedInput{reader: stdin}
	}
	_ = shared.shared.use()
	self.ownReader = shared
	self.ownInput, err = self.standFor(shared)
	return err
}

func (self *script) start(ctx context.Context, args *scriptArgs) error {
	self.stderr = args.stderr
	stdin := args.stdin
	if stdin == nil {
		stdin = &deviceFile{Reader: nameDevices["null"]()}
	}
	if err := self.takeInput(ctx, stdin); err != nil {
		return err
	}
	given := args.environ
	if self.depth == 0 {
		given = maps.Clone(given)
		if given == nil {
			given = map[string]string{}
		}
		level, _ := strconv.Atoi(given["SHLVL"])
		given["SHLVL"] = strconv.Itoa(level + 1)
	}
	names := []string{"GID"}
	if _, ok := given["HOME"]; !ok {
		names = append(names, "HOME")
	}
	// each of them in Guard: the interpreter calls them in the goroutines of its pipes and background jobs too
	options := []interp.RunnerOption{
		interp.StdIO(self.ownInput, args.stdout, &complaints{script: self, writer: args.stderr}),
		interp.Env(environment{nameValues: given, own: self.ownVariables(args)}),
		interp.Params(append([]string{"--"}, args.words...)...),
		interp.CallHandler(func(ctx context.Context, args []string) ([]string, error) {
			return guarded(ctx, func() ([]string, error) { return self.call(ctx, args) })
		}),
		interp.ExecHandlers(func(interp.ExecHandlerFunc) interp.ExecHandlerFunc {
			return func(ctx context.Context, args []string) error {
				return Guard(ctx, func() error { return self.exec(ctx, args) })
			}
		}),
		interp.OpenHandler(func(ctx context.Context, name string, flag int, mode os.FileMode) (io.ReadWriteCloser, error) {
			return guarded(ctx, func() (io.ReadWriteCloser, error) { return self.open(ctx, name, flag, mode) })
		}),
		interp.StatHandler(func(ctx context.Context, name string, follow bool) (fs.FileInfo, error) {
			return guarded(ctx, func() (fs.FileInfo, error) { return self.stat(ctx, name, follow) })
		}),
		interp.ReadDirHandler2(func(ctx context.Context, name string) ([]fs.DirEntry, error) {
			return guarded(ctx, func() ([]fs.DirEntry, error) { return self.readDir(ctx, name) })
		}),
		interp.AccessHandler(func(ctx context.Context, name string, mode interp.AccessMode) error {
			return Guard(ctx, func() error { return self.access(ctx, name, mode) })
		}),
		interp.ProcSubstHandler(func(ctx context.Context, operator syntax.ProcOperator) (*interp.ProcSubstFile, error) {
			return guarded(ctx, func() (*interp.ProcSubstFile, error) { return self.substitute(ctx, operator) })
		}),
	}
	if self.typed {
		// aliases, and commands in the background that go on after their line
		options = append(options, interp.Interactive(true), interp.BackgroundContext(args.background))
	}
	runner, err := interp.New(options...)
	if err != nil {
		return err
	}
	// set as a field, since interp.Dir would look for it on the disk
	runner.Dir = cleanDir(args.dir)
	self.runner = runner
	setup := "unset " + strings.Join(names, " ") + "\nenable -n " + strings.Join(ownBuiltins, " ")
	file, err := syntax.NewParser().Parse(strings.NewReader(setup), "")
	if err != nil {
		return err
	}
	for _, statement := range file.Stmts {
		if err := runner.Run(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// What a shell sets for its script beside what it is given.
func (self *script) ownVariables(args *scriptArgs) map[string]expand.Variable {
	text := func(value string) expand.Variable { return expand.Variable{Set: true, Kind: expand.String, Str: value} }
	fixed := func(value string) expand.Variable {
		return expand.Variable{Set: true, ReadOnly: true, Kind: expand.String, Str: value}
	}
	flags := "hB"
	switch {
	case self.fromWords:
		flags += "c"
	case self.fromInput:
		flags += "s"
	}
	if self.typed {
		flags = sortedFlags(flags + "i")
	}
	names := map[string]expand.Variable{
		"UID": fixed(shellUserId), "EUID": fixed(shellUserId), "GID": text(""), "HOME": text(""), "HOSTNAME": text(self.host), "HOSTTYPE": text("x86_64"), "MACHTYPE": text("x86_64-pc-linux-gnu"),
		"OSTYPE": text("linux-gnu"), "BASH": text("/usr/bin/bash"), "BASH_VERSION": text("5.2.37(1)-release"), "OPTERR": text("1"), "PS4": text("+ "),
		"BASH_VERSINFO": {Set: true, ReadOnly: true, Kind: expand.Indexed, List: []string{"5", "2", "37", "1", "release", "x86_64-pc-linux-gnu"}},
		"SHELL":         text("/bin/bash"), "TERM": text("dumb"),
		"BASH_ARGV0": text(self.name), "BASH_SUBSHELL": text("0"), "SECONDS": text("0"),
		shellPidName: text(self.pid()), shellParentName: text("1"), shellFlagsName: text(flags), shellOptionsName: text(" "), shellDepthName: text("0"),
		shellLinesName: {Set: true, ReadOnly: true, Kind: expand.Indexed, List: lineEndTexts()},
	}
	if !self.fromWords {
		names["BASH_SOURCE"] = expand.Variable{Set: true, Kind: expand.Indexed, List: []string{self.name}}
		if self.fromInput {
			delete(names, "BASH_SOURCE")
		}
	}
	return names
}

// The number of the one user there is.
const shellUserId = "1000"

// What $$ answers: another number for each script of a run, and for each run.
func (self *script) pid() string { return strconv.Itoa(self.shell.pid + self.depth) }

// The next run's first number.
var shellPids = sync.OnceValue(func() *atomic.Int64 {
	made := &atomic.Int64{}
	made.Store(int64(1000 + rand.IntN(20000)))
	return made
})

func randomNumber() int { return rand.IntN(32768) }

// Whether an environment names a locale in which each byte is a character. Without one, a script's text is UTF-8.
func isByteLocale(nameValues map[string]string) bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if value := nameValues[name]; value != "" {
			return value == "C" || value == "POSIX"
		}
	}
	return false
}

// Reads a text into lines that are ready to run. mistake is what bash doesn't take, which stands after them, and refused
// what can't run here at all.
func (self *script) read(text string, line uint, source string) (lines []*scriptLine, mistake *syntaxMistake, refused string) {
	made := &preparer{script: self, line: line, source: source, functionSource: source}
	if self.fromWords {
		made.functionSource = "environment"
	}
	statements, mistake, refused := self.readStatements(made, text)
	if refused != "" {
		return nil, nil, refused
	}
	text = made.text
	outer := self.warnings
	defer func() { self.warnings = outer }()
	if self.fromWords && mistake == nil && 0 < len(statements) {
		made.final = statements[len(statements)-1]
	}
	for begin := 0; begin < len(statements); {
		end := begin + 1
		for end < len(statements) && startsOnLineOf(statements[end-1], statements[end]) {
			end += 1
		}
		at := int(statements[begin].Pos().Offset())
		stop := int(statements[end-1].End().Offset())
		one := &scriptLine{at: at, extends: hasExtendedPattern(statements[begin:end])}
		if at <= stop && stop <= len(text) {
			one.text = text[at:stop]
		}
		self.warnings = nil
		one.statements = made.statements(statements[begin:end])
		one.warnings = self.warnings
		if made.missing != "" {
			return nil, nil, made.missing
		}
		lines = append(lines, one)
		begin = end
	}
	return lines, mistake, ""
}

// The statements of a text, as far as bash would take it, and what of it bash doesn't.
func (self *script) readStatements(made *preparer, text string) (statements []*syntax.Stmt, mistake *syntaxMistake, refused string) {
	self.uses.read(text)
	if strings.Contains(text, "\r\n") {
		text = repairReturns(text)
	}
	for repaired := false; ; repaired = true {
		var parseErr error
		statements = nil
		for statement, err := range syntax.NewParser(syntax.Variant(syntax.LangBash)).StmtsSeq(strings.NewReader(text)) {
			if err == nil {
				err = functionWithoutName(statement)
			}
			if err != nil {
				parseErr = err
				break
			}
			if parseErr = badOperator(text, statement); parseErr != nil {
				break
			}
			statements = append(statements, statement)
		}
		made.text = text
		if parseErr == nil {
			return statements, nil, ""
		}
		if mistake = (&syntaxReader{text: text, extended: true}).mistake(); mistake != nil {
			break
		}
		again := repair(text)
		if repaired || again == text {
			return nil, nil, syntaxText(parseErr, made.line)
		}
		text = again
	}
	before := slices.IndexFunc(statements, func(one *syntax.Stmt) bool { return mistake.begin <= int(one.Pos().Offset()) })
	if 0 <= before {
		statements = statements[:before]
	}
	return statements, mistake, ""
}

func startsOnLineOf(before *syntax.Stmt, statement *syntax.Stmt) bool {
	end := before.End()
	if before.Semicolon.IsValid() {
		end = before.Semicolon
	}
	return statement.Pos().Line() == end.Line()
}

// Whether statements have a pattern such as @(a|b), but in [[ ]], where it is always one.
func hasExtendedPattern(statements []*syntax.Stmt) bool {
	found := false
	for _, statement := range statements {
		syntax.Walk(statement, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.TestClause:
				return false
			case *syntax.ExtGlob:
				found = true
			case *syntax.CaseClause:
				for _, item := range node.Items {
					for _, word := range item.Patterns {
						if literal := word.Lit(); strings.Contains(literal, "(") && !strings.Contains(literal, `\(`) {
							found = true
						}
					}
				}
			}
			return !found
		})
	}
	return found
}

// Writes what bash takes and the parser doesn't in another way: expressions and parameters that fail only when they are
// reached, and subscripts that are no expression.
func repair(text string) string {
	reader := &syntaxReader{text: text, extended: true}
	if reader.mistake() != nil {
		return text
	}
	type edit struct {
		at, end int
		text    string
	}
	edits := []edit{}
	quote := func(text string) string {
		return `"` + strings.ReplaceAll(text, `"`, `\"`) + `"`
	}
	parses := func(text string) bool {
		file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
		return err == nil && badOperator(text, file) == nil
	}
	slices.SortStableFunc(reader.spans, func(x syntaxSpan, y syntaxSpan) int { return x.at - y.at })
	done := 0
	for _, span := range reader.spans {
		if span.at < done {
			continue
		}
		whole, inner := text[span.at:span.end], ""
		if span.innerAt <= span.innerEnd {
			inner = text[span.innerAt:span.innerEnd]
		}
		made := ""
		switch span.kind {
		case spanExpansion:
			if parses(": " + whole) {
				continue
			}
			made = "$(<'\x01a0:'" + quote(inner) + ")"
		case spanCommand:
			if parses(whole) {
				continue
			}
			made = "'\x01(('" + " " + quote(inner)
		case spanParameter:
			if parses(": \"" + whole + "\"") {
				continue
			}
			if at, end := strings.IndexByte(inner, '['), strings.LastIndexByte(inner, ']'); 0 < at && at < end {
				if again := "${" + inner[:at+1] + quote(inner[at+1:end]) + inner[end:] + "}"; parses(": " + again) {
					edits, done = append(edits, edit{at: span.at, end: span.end, text: again}), span.end
					continue
				}
			}
			if name, operator, ok := cutToggle(inner); ok {
				made = "$(<'\x01" + operator + "0:'\"${" + name + "}\")"
			} else {
				made = "$(<'\x01b0:'" + quoteOperand(inner) + ")"
			}
		case spanSubscript:
			if parses(whole + "=1") {
				continue
			}
			made = text[span.at:span.innerAt] + quote(inner) + "]"
			if inner == "" {
				made = "'\x01subscript' '" + whole + "'"
			}
		case spanLet:
			made = "'\x01let'"
		case spanDeclared:
			made = quoteOperand(whole)
		default:
			continue
		}
		edits = append(edits, edit{at: span.at, end: span.end, text: made})
		done = span.end
	}
	for _, one := range slices.Backward(edits) {
		text = text[:one.at] + one.text + text[one.end:]
	}
	return text
}

// ${name~} and ${name~~}, which turn small letters into capitals and back.
func cutToggle(text string) (name string, letter string, ok bool) {
	name, all := strings.CutSuffix(text, "~~")
	if all {
		return name, "t", isVariableName(name)
	}
	return text, "", false
}

// A return before a line's end is a character of the word it stands in, which the parser would leave out.
func repairReturns(text string) string {
	reader := &syntaxReader{text: text, extended: true}
	reader.mistake()
	slices.SortStableFunc(reader.spans, func(x syntaxSpan, y syntaxSpan) int { return x.at - y.at })
	last := len(text)
	for _, span := range slices.Backward(reader.spans) {
		if last <= span.at {
			continue
		}
		switch span.kind {
		case spanReturn:
			text, last = text[:span.at]+`$'\r'`+text[span.end:], span.at
		case spanQuotedReturn:
			text, last = text[:span.at]+"\r"+text[span.at:], span.at
		}
	}
	return text
}

// The error of a statement that has `()a`, a function without a name. The parser takes it, as another shell does, and
// bash doesn't. nil for any other statement.
func functionWithoutName(statement *syntax.Stmt) error {
	var found error
	syntax.Walk(statement, func(node syntax.Node) bool {
		if function, ok := node.(*syntax.FuncDecl); ok && function.Name == nil && found == nil {
			found = syntax.ParseError{Pos: function.Pos(), Text: "a function without a name"}
		}
		return found == nil
	})
	return found
}

// A script that the parser doesn't take though bash may.
func syntaxText(err error, line uint) string {
	switch mistake := err.(type) {
	case syntax.ParseError:
		return fmt.Sprintf("line %d: this can't run here: %s", mistake.Pos.Line()+line, mistake.Text)
	case syntax.LangError:
		return fmt.Sprintf("line %d: this can't run here: %s", mistake.Pos.Line()+line, mistake.Feature)
	}
	return "this can't run here: " + err.Error()
}

func (self *script) sayMistake(writer io.Writer, before string, mistake *syntaxMistake, line uint) {
	if self.typed {
		// the person sees the line itself
		fmt.Fprintf(writer, "%s%s\n", before, withoutLine(mistake.lines[0]))
		return
	}
	for _, one := range mistake.lines {
		if line != 0 {
			// the line is counted from where the text itself stands
			if rest, ok := strings.CutPrefix(one, "line "); ok {
				number, said, _ := strings.Cut(rest, ":")
				if at, err := strconv.Atoi(number); err == nil {
					one = fmt.Sprintf("line %d:%s", at+int(line), said)
				}
			}
		}
		fmt.Fprintf(writer, "%s%s\n", before, one)
	}
}

// What is said of a line without its number at the start.
func withoutLine(text string) string {
	if rest, ok := strings.CutPrefix(text, "line "); ok {
		if number, said, ok := strings.Cut(rest, ": "); ok && isDigits(number) {
			return said
		}
	}
	return text
}

// Runs a script's text, or its own input where text is nil, and answers its status. An error is a limit it met.
func (self *script) run(ctx context.Context, args *scriptArgs, text *string) (int, error) {
	self.bytes = isByteLocale(args.environ)
	for _, words := range args.options {
		self.uses.read(strings.Join(words, " "))
	}
	if text != nil {
		// a script that can't run here is refused before anything of it ran
		lines, mistake, refused := self.read(*text, 0, self.name)
		if refused != "" {
			fmt.Fprintf(args.stderr, "%s: %s\n", self.name, refused)
			return StatusUsage, nil
		}
		if err := self.start(ctx, args); err != nil {
			return StatusUsage, err
		}
		self.prepareShell(ctx, args)
		end := self.runLines(ctx, lines, mistake, args.stderr)
		self.watchEnd(*text, len(lines), mistake)
		return self.finish(ctx, end)
	}
	if err := self.start(ctx, args); err != nil {
		return StatusUsage, err
	}
	self.prepareShell(ctx, args)
	return self.finish(ctx, self.runInput(ctx, args))
}

// Options that bash was given, and the functions of the scripts around this one.
func (self *script) prepareShell(ctx context.Context, args *scriptArgs) {
	self.shell.functionLock.Lock()
	functions := maps.Clone(self.shell.nameFunctions)
	self.shell.functionLock.Unlock()
	for _, name := range slices.Sorted(maps.Keys(functions)) {
		if lines, mistake, refused := self.read(functions[name], 0, self.name); mistake == nil && refused == "" {
			self.runLines(ctx, lines, nil, io.Discard)
		}
	}
	for _, words := range args.options {
		statement := &syntax.Stmt{Cmd: &syntax.CallExpr{Args: []*syntax.Word{}}}
		for _, word := range words {
			statement.Cmd.(*syntax.CallExpr).Args = append(statement.Cmd.(*syntax.CallExpr).Args, quotedWord(word))
		}
		self.runStatement(ctx, statement)
	}
	self.executed.Store(0)
	self.named.Store(0)
}

// What ended a script, for finish.
type scriptEnd struct {
	status int
	err    error
}

func (self *script) runStatement(ctx context.Context, statement *syntax.Stmt) *scriptEnd {
	return self.runNode(ctx, statement)
}

func (self *script) runNode(ctx context.Context, node syntax.Node) *scriptEnd {
	err := self.runner.Run(ctx, node)
	status := interp.ExitStatus(0)
	switch {
	case errors.As(err, &status):
		return &scriptEnd{status: int(status)}
	case err != nil:
		return &scriptEnd{status: 1, err: err}
	}
	return &scriptEnd{}
}

func (self *script) runLines(ctx context.Context, lines []*scriptLine, mistake *syntaxMistake, stderr io.Writer) *scriptEnd {
	end := &scriptEnd{}
	for _, line := range lines {
		if self.isVerbose() {
			self.showLine(line)
		}
		var ends bool
		if end, ends = self.runLine(ctx, line); ends {
			return end
		}
	}
	if mistake != nil {
		before := self.name + ": "
		if self.fromWords {
			before += "-c: "
		}
		self.sayMistake(plainWriter(self.stderr), before, mistake, 0)
		end = self.statusStep(ctx, mistake.status)
		// set -n keeps the step from running
		end.status = mistake.status
	}
	return end
}

// A statement that only sets $?, so that a trap sees it.
func (self *script) statusStep(ctx context.Context, status int) *scriptEnd {
	return self.runStatement(ctx, hiddenStep(sayName, quotedWord(strconv.Itoa(status))))
}

// Runs the commands of one line, and says whether the script ends with them.
func (self *script) runLine(ctx context.Context, line *scriptLine) (end *scriptEnd, ends bool) {
	if line.extends && !self.extended {
		mistake := &syntaxMistake{lines: []string{"line 1: syntax error near unexpected token `('"}}
		if made := (&syntaxReader{text: line.text}).mistake(); made != nil {
			mistake = made
		}
		before := self.name + ": "
		if self.fromWords {
			before += "-c: "
		}
		self.sayMistake(plainWriter(self.stderr), before, mistake, 0)
		return self.statusStep(ctx, StatusUsage), true
	}
	for _, warning := range line.warnings {
		if self.typed {
			warning = withoutLine(warning)
		}
		fmt.Fprintf(plainWriter(self.stderr), "%s: %s\n", self.name, warning)
	}
	if len(line.statements) == 0 {
		return &scriptEnd{}, false
	}
	// as one command, so that a mistake that ends the line ends it. No statement is around it, whose failure would end the
	// script of set -e
	var command syntax.Node = line.statements[0]
	if 1 < len(line.statements) {
		command = block(line.statements...)
	}
	self.unset.Store(false)
	end = self.runNode(ctx, command)
	if status := self.killed.Load(); status != 0 {
		return &scriptEnd{status: int(status)}, true
	}
	if end.err != nil || self.runner.Exited() {
		if ended := self.exitStatus.Swap(0); ended != 0 {
			end.status = int(ended) - 1
		}
		if self.unset.Load() && end.status == 1 && self.fromWords && !strings.Contains(self.runner.Vars[shellFlagsName].String(), "e") {
			// bash -c ends otherwise than a script's file does
			end = self.statusStep(ctx, StatusNotFound)
		}
		return end, true
	}
	return end, false
}

// Runs the script's own input, which its commands read on from where the script is.
func (self *script) runInput(ctx context.Context, args *scriptArgs) *scriptEnd {
	end, text, line := &scriptEnd{}, "", uint(0)
	for {
		more, err := self.inputLine(ctx)
		text += more
		if err != nil && text == "" {
			return end
		}
		if self.settings.ScriptByteCount < len(text) {
			fmt.Fprintf(args.stderr, "%s: the script is longer than %d bytes\n", self.name, self.settings.ScriptByteCount)
			return &scriptEnd{status: StatusUsage}
		}
		if err == nil && needsMore(text) {
			continue
		}
		var ends bool
		if end, ends = self.runText(ctx, text, line, end); ends || err != nil {
			return end
		}
		line += uint(strings.Count(text, "\n"))
		text = ""
	}
}

// Runs a whole piece of a script that is given piece by piece, after line lines of it, and says whether the script ends
// with it. A piece without a command ends as the one before it did.
func (self *script) runText(ctx context.Context, text string, line uint, before *scriptEnd) (end *scriptEnd, ends bool) {
	lines, mistake, refused := self.read(text, line, self.name)
	if refused != "" {
		if self.typed {
			refused = withoutLine(refused)
		}
		fmt.Fprintf(plainWriter(self.stderr), "%s: %s\n", self.name, refused)
		return self.statusStep(ctx, StatusUsage), true
	}
	end = before
	for _, one := range lines {
		if end, ends = self.runLine(ctx, one); ends {
			return end, true
		}
	}
	if mistake != nil {
		self.sayMistake(plainWriter(self.stderr), self.name+": ", mistake, line)
		return self.statusStep(ctx, mistake.status), true
	}
	return end, false
}

// The next line of the script's own input, a byte at a time, so that the rest is there for its commands.
func (self *script) inputLine(ctx context.Context) (string, error) {
	line, one := []byte{}, [1]byte{}
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		count, err := self.ownReader.Read(one[:])
		if count == 1 {
			if line = append(line, one[0]); one[0] == '\n' {
				return string(line), nil
			}
		}
		if err != nil || self.settings.ScriptByteCount < len(line) {
			return string(line), io.EOF
		}
	}
}

// Whether the text is the beginning of a command that goes on in the next line.
func needsMore(text string) bool {
	if strings.HasSuffix(text, "\\\n") {
		return true
	}
	incomplete := false
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	for _, err := range parser.StmtsSeq(strings.NewReader(text)) {
		incomplete = err != nil && syntax.IsIncomplete(err)
	}
	if incomplete {
		return true
	}
	// a here-document without its end, or what bash looks for the end of
	reader := &syntaxReader{text: text}
	mistake := reader.mistake()
	return reader.openDocument || mistake != nil && (strings.Contains(mistake.lines[0], "unexpected EOF") || strings.Contains(mistake.lines[0], "unexpected end of file"))
}

// Runs the trap of the script's end, closes what it has open and answers its status.
func (self *script) finish(ctx context.Context, end *scriptEnd) (int, error) {
	defer func() {
		self.closeStreams()
		self.outwardPipes.await(ctx)
	}()
	if end.err != nil {
		return end.status, end.err
	}
	self.settleLeft(ctx, end.status)
	if text, set := self.trapText("EXIT"); set && text != "" && self.killed.Load() == 0 {
		self.statusStep(ctx, end.status)
		self.trapStatus.Store(0)
		ran := self.runStatement(ctx, hiddenStep(leaveName))
		if ran.err != nil {
			return ran.status, ran.err
		}
		if self.runner.Exited() {
			return ran.status, nil
		}
	}
	if closed := self.runStatement(ctx, hiddenStep(closeName)); closed.err != nil {
		return closed.status, closed.err
	}
	return end.status, nil
}

func (self *script) trapText(signal string) (string, bool) {
	variable := self.runner.Vars[shellTrapName+signal]
	return variable.String(), variable.IsSet()
}

func (self *script) isVerbose() bool {
	return strings.Contains(self.runner.Vars[shellFlagsName].String(), "v")
}

func (self *script) showLine(line *scriptLine) {
	if line.text != "" {
		fmt.Fprintln(plainWriter(self.stderr), line.text)
	}
}

// Runs a command that a script names: one of bash's own, one of ours, or "command not found".
func (self *script) exec(ctx context.Context, args []string) error {
	name := args[0]
	made := self.placeOf(ctx)
	if hidden, ok := strings.CutPrefix(name, hiddenMark); ok {
		return self.hidden(ctx, made, hidden, args[1:])
	}
	self.executed.Add(1)
	if name != checkSavedName {
		self.named.Add(1)
	}
	if self.crashed != nil {
		defer func() {
			if cause := recover(); cause != nil {
				self.crashed()
				panic(cause)
			}
		}()
	}
	if err := self.beginOutput(ctx, made); err != nil {
		return err
	}
	err := self.runNamed(ctx, made, args)
	self.noteElement(made.reading, name, err)
	return err
}

func (self *script) runNamed(ctx context.Context, made *note, args []string) error {
	name := args[0]
	if command := self.builtins[name]; command != nil {
		return self.runCommand(ctx, self.newCall(ctx, args), command)
	}
	if isShellBuiltin(name) {
		return self.builtin(ctx, made, name, args[1:])
	}
	return self.program(ctx, made, args)
}

// Opens the file of the command's redirection where that waited for its words.
func (self *script) beginOutput(ctx context.Context, made *note) error {
	handler := interp.HandlerCtx(ctx)
	output, _ := plainWriter(handler.Stdout).(*redirectedFile)
	if output == nil {
		return nil
	}
	late, ok := output.File.(*lateFile)
	if !ok {
		return nil
	}
	if _, isFirst, err := late.begin(); err != nil && isFirst {
		self.complain(handler.Stderr, made.before()+output.shown+": "+errorText(err))
		return interp.ExitStatus(1)
	}
	return nil
}

// The note of the command that runs, by its position, or else the last place the script said.
func (self *script) placeOf(ctx context.Context) *note {
	if position := interp.HandlerCtx(ctx).Pos; position.IsValid() && position.Offset()&notePosition != 0 {
		made := self.noteAt(int(position.Offset() &^ notePosition))
		self.setPlace(made)
		return made
	}
	return self.place()
}

func (self *script) program(ctx context.Context, made *note, args []string) error {
	name := args[0]
	call := self.newCall(ctx, args)
	call.last, call.reading = made.last, made.reading
	if name := commandName(name); name == "env" || name == "printenv" {
		// bash tells a program where it was found
		call.environ = &changedEnviron{Environ: call.environ, nameValues: map[string]string{"_": path.Join(commandFolder, name)}}
	}
	command, err := self.command(ctx, call, name)
	if err != nil {
		text := errorText(err)
		if err == errNoCommand && !strings.Contains(name, "/") {
			text = "command not found"
			if path := call.environ.Get("PATH"); path.IsSet() && path.String() == "" {
				text = "No such file or directory"
			}
		}
		fmt.Fprintf(call.Stderr, "%s%s: %s\n", made.before(), shownCommand(name, isByteEnvironment(call.environ)), text)
		if err != errNoCommand && err != errNoInterpreter {
			return interp.ExitStatus(StatusCannotRun)
		}
		hint := insteadHint(name)
		if self.missing != nil {
			hint = cmp.Or(self.missing(name), hint)
		}
		if hint != "" {
			fmt.Fprintln(call.Stderr, hint)
		}
		return interp.ExitStatus(StatusNotFound)
	}
	return self.runCommand(ctx, call, command)
}

// A command's name as bash shows it, where it has bytes that no terminal shows. bytes is for a locale without letters
// above 0x7e.
func shownCommand(name string, bytes bool) string {
	for _, c := range name {
		if c < 0x20 || c == 0x7f || c == utf8.RuneError || 0x7f < c && bytes {
			return quoteAnsi(name, bytes || !utf8.ValidString(name))
		}
	}
	return name
}

// Runs a command of ours, whose files are kept together once it has ended. One that writes to a pipe nobody reads any
// more ends there, as a signal ends a program.
func (self *script) runCommand(ctx context.Context, call *Call, command Command) error {
	self.runningCount.Add(1)
	defer self.runningCount.Add(-1)
	files, save := self.files.forCommand(call)
	call.Files = files
	call.watchChanging()
	if _, ok := call.Stdout.(*closedStream); ok && call.Name == "cat" {
		// it looks at its output first
		return statusError(call.Fail("standard output: %s", errBadStream))
	}
	callCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	// a command that waits for its input, without looking at what it writes or how long it may run
	goOn := endReads(callCtx, call.Stdin)
	output := &watchedOutput{writer: call.Stdout, stop: func() { stop(ErrCommandEnded) }}
	if _, ok := output.writer.(*closedStream); ok {
		output.writer = &closedStream{}
	}
	call.Stdout, call.Stderr = output, &watchedErrors{writer: call.Stderr, ctx: callCtx}
	status := StatusCrashed
	// where it crashes, the run is over, and what it changed is let go of below
	_ = Guard(ctx, func() error {
		status = command(callCtx, call)
		return nil
	})
	goOn()
	if err := ctx.Err(); err != nil {
		// stopped, and what it didn't finish isn't saved but let go of
		if context.Cause(ctx) == ErrCommandEnded {
			ctx = context.WithoutCancel(ctx)
		}
		_ = save(ctx)
		return err
	}
	if output.isBroken() {
		status = StatusPipe
	} else if call.sayClosed() {
		status = max(status, 1)
	}
	if closed, ok := call.Stdin.(*closedStream); ok && call.Name == "cat" && closed.wasTried() {
		call.Fail("closing standard input: %s", errBadStream)
	}
	status = max(status, call.FailFiles("", save(ctx)))
	if err := ctx.Err(); err != nil {
		return err
	}
	return statusError(status)
}

func cmpOr(text string, otherwise string) string {
	if text != "" {
		return text
	}
	return otherwise
}

func statusError(status int) error {
	if status == 0 {
		return nil
	}
	return interp.ExitStatus(uint8(status))
}

// Standard output of one command, which notes that nobody reads it any more.
type watchedOutput struct {
	writer io.Writer
	stop   func()
	broken atomic.Bool
	// The command goes on without its reader, as tee -p does.
	ignored atomic.Bool
}

func (self *watchedOutput) Write(data []byte) (int, error) {
	count, err := self.writer.Write(data)
	if err != nil && isPipeClosed(err) && !self.ignored.Load() {
		self.broken.Store(true)
		self.stop()
	}
	return count, err
}

// Whether nobody reads the pipe any more, for a command that waits and writes nothing meanwhile.
func (self *watchedOutput) isReaderGone() bool { return self.isBroken() || isReaderGone(self.writer) }

func (self *watchedOutput) isBroken() bool { return self.broken.Load() }

// Standard error of one command, which says nothing more once it was ended.
type watchedErrors struct {
	writer io.Writer
	ctx    context.Context
}

func (self *watchedErrors) Write(data []byte) (int, error) {
	if self.ctx.Err() != nil {
		return len(data), nil
	}
	return self.writer.Write(data)
}

// Says that a command wrote to a standard output that is closed, once.
func (self *Call) sayClosed() bool {
	writer := self.Stdout
	if watched, ok := writer.(*watchedOutput); ok {
		writer = watched.writer
	}
	closed, ok := writer.(*closedStream)
	if !ok || !closed.wasTried() {
		return false
	}
	closed.forget()
	text := "write error"
	if self.Name == "yes" {
		text = "standard output"
	}
	self.Fail("%s: %s", text, errBadStream)
	return true
}

// Where a command's name is found, first by first: in the folders that have this package's commands, and among the
// script's own files in the others.
func (self *shell) placesOnPath(ctx context.Context, call *Call, name string) []string {
	list := "/usr/bin"
	if call.environ != nil && !self.pathIgnored {
		if variable := call.environ.Get("PATH"); variable.IsSet() {
			list = variable.String()
		}
	}
	places := []string{}
	for _, folder := range strings.Split(list, ":") {
		if isCommandFolder(folder) {
			if self.commands[name] != nil {
				places = append(places, path.Join(folder, name))
			}
			continue
		}
		if folder == "" {
			continue
		}
		if info, err := call.Files.Stat(ctx, path.Join(wholeName(call.Dir, folder), name)); err == nil && info.Mode().IsRegular() {
			places = append(places, path.Join(folder, name))
		}
	}
	return places
}

func (self *shell) onPath(ctx context.Context, call *Call, name string) (string, bool) {
	places := self.placesOnPath(ctx, call, name)
	if len(places) == 0 {
		return "", false
	}
	return places[0], true
}

func isCommandFolder(folder string) bool {
	switch path.Clean(folder) {
	case "/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/usr/local/sbin":
		return true
	}
	return false
}
