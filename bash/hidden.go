package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// The commands that preparer puts into a script, each after hiddenMark.
const (
	// Answers $? as it was.
	sameName = "same"
	// Sets the variables of the time.
	secondsName = "seconds"
	// Sets PIPESTATUS from the last command, unless a pipeline has set it.
	pipesName = "pipes"
	// Keeps the status of a pipeline's element, and sets PIPESTATUS from all.
	// Begins to take the time of a command, and says how long it took.
	clockName    = "clock"
	timesName    = "times taken"
	elementName  = "element"
	pipelineName = "pipeline"
	// Runs the trap of DEBUG.
	debugName = "debug"
	// Begins and ends a subshell.
	enterName = "enter"
	leaveName = "leave"
	// Turns set -e off, as within $(...).
	goOnName = "goon"
	// Says a message and ends with a status.
	sayName = "say"
	// Ends the script, so that what exec opened is closed.
	closeName = "close"
	// $(<file).
	readFileName = "read file"
	// Keeps the status of a substitution for the rest of its command.
	substitutedName = "substituted"
	// Begins a function, ends it, and tells of a new one.
	callName     = "call"
	returnName   = "return"
	functionName = "function"
	// The status of a program whose here-document failed.
	documentName = "document"
	// Splits a word.
	fieldsName = "fields"
	// A command failed: the trap of ERR.
	failedName = "failed"
	// Keep what a loop ends with.
	loopTestName = "loop test"
	loopBodyName = "loop body"
	loopEndName  = "loop end"
	// Tell set -x of a substitution and of what [[ ]] compares.
	deeperName = "deeper"
	traceName  = "trace"
	// Says what is wrong with the rest of a file.
	mistakeName = "mistake"
	// Ends a sourced file, for BASH_SOURCE.
	sourcedName = "sourced"
	// Opens the streams of a coprocess, and closes those that only it has.
	coprocessName = "coprocess"
	// Quotes the elements of a list, as "${a[@]@Q}" has them.
	quoteListName = "quote list"
)

// How a loop is: the status of its last command, and whether its condition ended it.
type loopStatus struct {
	last int
	over bool
}

func (self *script) hidden(ctx context.Context, made *note, name string, words []string) error {
	handler := interp.HandlerCtx(ctx)
	same := statusError(handler.LastExitStatus)
	switch name {
	case sameName:
		return same
	case secondsName:
		self.setSeconds(ctx, handler.Env, 0 < len(words))
		return same
	case pipesName:
		if variable := handler.Env.Get("PIPESTATUS"); !variable.IsSet() || !self.isFreshPipeline() {
			self.quietly(ctx, "PIPESTATUS=("+strconv.Itoa(handler.LastExitStatus)+")")
		}
		return same
	case clockName:
		self.noteLock.Lock()
		defer self.noteLock.Unlock()
		if self.noteStarts == nil {
			self.noteStarts = map[string][]time.Time{}
		}
		self.noteStarts[words[0]] = append(self.noteStarts[words[0]], time.Now())
		return same
	case timesName:
		self.noteLock.Lock()
		starts := self.noteStarts[words[0]]
		took := time.Duration(0)
		if last := len(starts) - 1; 0 <= last {
			took, self.noteStarts[words[0]] = time.Since(starts[last]), starts[:last]
		}
		self.noteLock.Unlock()
		self.sayTimes(handler, took, words[1] == "p")
		return same
	case elementName:
		self.noteLock.Lock()
		if self.pipeStatuses == nil {
			self.pipeStatuses = map[string]map[int]int{}
		}
		if self.pipeStatuses[words[0]] == nil {
			self.pipeStatuses[words[0]] = map[int]int{}
		}
		at, _ := strconv.Atoi(words[1])
		self.pipeStatuses[words[0]][at] = handler.LastExitStatus
		self.noteLock.Unlock()
		return same
	case pipelineName:
		self.noteLock.Lock()
		statuses := self.pipeStatuses[words[0]]
		delete(self.pipeStatuses, words[0])
		self.noteLock.Unlock()
		count, _ := strconv.Atoi(words[1])
		list := []string{}
		for at := range count {
			status, ok := statuses[at]
			if !ok {
				// set -e or a signal ended it
				status = 1
			}
			list = append(list, strconv.Itoa(status))
		}
		self.quietly(ctx, "PIPESTATUS=("+strings.Join(list, " ")+")")
		self.freshPipeline.Store(self.executed.Load())
		return same
	case debugName:
		number, _ := strconv.Atoi(words[0])
		self.setPlace(self.noteAt(number))
		self.runTrap(ctx, handler, "DEBUG")
		return same
	case enterName:
		self.enter(ctx, handler)
		return same
	case leaveName:
		if status, ok := self.runExitTrap(ctx, handler, handler.LastExitStatus); ok {
			return self.native(ctx, "exit", strconv.Itoa(status))
		}
		return same
	case goOnName:
		if !self.hasOption(handler.Env, "inherit_errexit") {
			self.quietly(ctx, "set +e")
		}
		return same
	case sayName:
		status, _ := strconv.Atoi(words[0])
		if 1 < len(words) {
			self.complain(handler.Stderr, made.before()+words[1])
		}
		return statusError(status)
	case closeName:
		return self.native(ctx, "exit", strconv.Itoa(handler.LastExitStatus))
	case readFileName:
		if len(words) != 2 {
			self.complain(handler.Stderr, made.before()+words[0]+": ambiguous redirect")
			return interp.ExitStatus(1)
		}
		return self.readFile(ctx, handler, made, words[1])
	case substitutedName:
		self.substituted.Store(int32(handler.LastExitStatus))
		return same
	case functionName:
		number, _ := strconv.Atoi(words[1])
		self.noteLock.Lock()
		self.nameFunctions[words[0]] = self.notes[number]
		self.noteLock.Unlock()
		return nil
	case callName:
		number, _ := strconv.Atoi(words[1])
		self.enterFunction(ctx, handler, words[0], self.noteAt(number), made)
		return same
	case returnName:
		self.runTrap(ctx, handler, "RETURN")
		return same
	case documentName:
		if self.unset.Swap(false) {
			return interp.ExitStatus(StatusNotFound)
		}
		return same
	case fieldsName:
		fields, unmatched, err := self.fields(ctx, handler.Env, cleanDir(handler.Dir), words[1])
		if err != nil {
			return err
		}
		if unmatched != "" {
			self.complain(handler.Stderr, made.before()+"no match: "+unmatched)
			return self.discard(ctx)
		}
		quoted := []string{}
		for _, field := range fields {
			quoted = append(quoted, quoteSource(field))
		}
		self.quietly(ctx, words[0]+"=("+strings.Join(quoted, " ")+")")
		return same
	case failedName:
		return self.failed(ctx, handler, made)
	case "subscript":
		name, _, _ := strings.Cut(words[0], "=")
		self.complain(handler.Stderr, made.before()+name+": bad array subscript")
		return self.discard(ctx)
	case loopEndName:
		// a loop answers its last command's status, which the interpreter loses. After break it is 0
		self.noteLock.Lock()
		status, ended := self.loopStatuses[words[0]]
		delete(self.loopStatuses, words[0])
		self.noteLock.Unlock()
		if !ended || !status.over {
			return same
		}
		return statusError(status.last)
	case loopBodyName, loopTestName:
		self.noteLock.Lock()
		if self.loopStatuses == nil {
			self.loopStatuses = map[string]loopStatus{}
		}
		status := self.loopStatuses[words[0]]
		if name == loopBodyName {
			status.last = handler.LastExitStatus
		} else {
			status.over = (handler.LastExitStatus == 0) == (words[1] == "until")
		}
		self.loopStatuses[words[0]] = status
		self.noteLock.Unlock()
		return same
	case mistakeName:
		self.complain(handler.Stderr, words[0])
		return interp.ExitStatus(1)
	case sourcedName:
		if sources := handler.Env.Get("BASH_SOURCE").List; 0 < len(sources) && self.sourceCount.Swap(0) != 0 {
			self.quietly(ctx, "BASH_SOURCE="+quotedList(sources[1:]))
		}
		return same
	case deeperName:
		change, _ := strconv.Atoi(words[0])
		self.level.Store(max(0, self.level.Load()+int32(change)))
		return same
	case traceName:
		if strings.Contains(handler.Env.Get(shellFlagsName).String(), "x") {
			self.complain(handler.Stderr, self.tracePrompt()+"[[ "+strings.Join(words, " ")+" ]]")
		}
		return same
	case coprocessName:
		return self.coprocess(words[0], words[1:], same)
	case quoteListName:
		quoted := []string{}
		for _, word := range words[1:] {
			quoted = append(quoted, quoteSource(quoteValue(word)))
		}
		self.quietly(ctx, words[0]+"=("+strings.Join(quoted, " ")+")")
		return same
	case "((":
		words = joinedWords(words)
		if strings.Contains(handler.Env.Get(shellFlagsName).String(), "x") {
			self.complain(handler.Stderr, self.tracePrompt()+"(( "+strings.TrimSpace(words[0])+" ))")
		}
		value, err := self.arithmetic(handler.Env, ctx).evaluate(words[0])
		if err != nil {
			return self.arithmeticFailure(ctx, handler, made, "((: ", err)
		}
		return statusError(int(arithmeticTruth(value == 0)))
	case "let":
		if len(words) == 0 {
			self.complain(handler.Stderr, made.before()+"let: expression expected")
			return interp.ExitStatus(1)
		}
		value := int64(0)
		for _, word := range words {
			var err error
			if value, err = self.arithmetic(handler.Env, ctx).evaluate(word); err != nil {
				return self.arithmeticFailure(ctx, handler, made, "let: ", err)
			}
		}
		return statusError(int(arithmeticTruth(value == 0)))
	case "[[":
		return self.condition(ctx, handler, made, joinedWords(words))
	case "declare":
		return self.declare(ctx, handler, made, words[0], words[1:])
	}
	return nil
}

func (self *script) isFreshPipeline() bool { return self.freshPipeline.Load() == self.executed.Load() }

func (self *script) arithmeticFailure(ctx context.Context, handler interp.HandlerContext, made *note, command string, err error) error {
	mistake := (*arithmeticError)(nil)
	if errors.As(err, &mistake) && mistake.unbound {
		self.complain(handler.Stderr, made.before()+err.Error())
		self.unset.Store(true)
		return self.native(ctx, "exit", "1")
	}
	if err.Error() != "" {
		self.complain(handler.Stderr, made.before()+command+err.Error())
	}
	return interp.ExitStatus(1)
}

// Runs one of the interpreter's builtins.
func (self *script) native(ctx context.Context, words ...string) error {
	return interp.HandlerCtx(ctx).Builtin(ctx, words)
}

// Runs a text in the shell that calls, which set -x doesn't show.
func (self *script) quietly(ctx context.Context, text string) error {
	self.silent.Add(1)
	defer self.silent.Add(-1)
	return self.native(ctx, "eval", text)
}

// Sets $? for what runs next in the shell that calls.
func (self *script) setStatus(ctx context.Context, status int) {
	self.quietly(ctx, "'"+hiddenMark+sayName+"' "+strconv.Itoa(status))
}

// Sets a variable of the shell that calls.
func (self *script) assign(ctx context.Context, name string, value string) error {
	return self.quietly(ctx, name+"="+quoteSource(value))
}

// A text as one word of a script, whatever bytes it has.
func quoteSource(text string) string {
	for i := range len(text) {
		if text[i] < 0x20 || 0x7e < text[i] {
			return quoteAnsi(text, true)
		}
	}
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// Ends the line of commands that runs, as bash does after some mistakes. The interpreter does so where an expansion
// grows without an end, which its printf says of a width like this one.
func (self *script) discard(ctx context.Context) error {
	self.silent.Add(1)
	defer self.silent.Add(-1)
	return self.native(ctx, "printf", "%99999999d", "1")
}

type secondsBase struct {
	// What SECONDS counts from.
	begin time.Time
}

func (self *script) setSeconds(ctx context.Context, environ expand.Environ, given bool) {
	now := self.shell.now()
	self.noteLock.Lock()
	if self.seconds.begin.IsZero() {
		self.seconds.begin = self.started
	}
	if given {
		value, _ := strconv.ParseInt(strings.TrimSpace(environ.Get("SECONDS").String()), 10, 64)
		self.seconds.begin = now.Add(-time.Duration(value) * time.Second)
	}
	count := int64(now.Sub(self.seconds.begin).Seconds())
	self.noteLock.Unlock()
	self.quietly(ctx, fmt.Sprintf("SECONDS=%d EPOCHSECONDS=%d EPOCHREALTIME=%d.%06d", count, now.Unix(), now.Unix(), now.Nanosecond()/1000))
}

func (self *script) readFile(ctx context.Context, handler interp.HandlerContext, made *note, name string) error {
	opened, err := self.openStream(ctx, handler, &streamSpec{name: name, mode: "r"}, made, 0)
	if err != nil {
		self.complain(handler.Stderr, made.before()+name+": "+errorText(err))
		return interp.ExitStatus(1)
	}
	defer opened.shared.release()
	if opened.reader == nil {
		return nil
	}
	if _, err := io.Copy(plainWriter(handler.Stdout), opened.reader); err != nil && !errors.Is(err, ErrIsDirectory) {
		return interp.ExitStatus(1)
	}
	return nil
}

// A subshell begins: it has its own depth, and no trap but those that ignore.
func (self *script) enter(ctx context.Context, handler interp.HandlerContext) {
	level, _ := strconv.Atoi(handler.Env.Get("BASH_SUBSHELL").String())
	text := &strings.Builder{}
	fmt.Fprintf(text, "BASH_SUBSHELL=%d", level+1)
	keeps := strings.Contains(handler.Env.Get(shellFlagsName).String(), "E")
	handler.Env.Each(func(name string, value expand.Variable) bool {
		if signal, ok := strings.CutPrefix(name, shellTrapName); ok && value.IsSet() && value.String() != "" && !(keeps && signal == "ERR") {
			text.WriteString("\nunset " + name)
		}
		return true
	})
	self.quietly(ctx, text.String())
	if keeps && handler.Env.Get(shellTrapName+"ERR").IsSet() {
		self.watchFailures(ctx)
	}
}

// Has the interpreter tell of each command that fails.
func (self *script) watchFailures(ctx context.Context) {
	_ = self.native(ctx, "trap", "'"+hiddenMark+failedName+"'", "ERR")
}

func (self *script) depthOf(environ expand.Environ) int {
	depth, _ := strconv.Atoi(environ.Get(shellDepthName).String())
	return depth
}

// A command failed where bash looks at it.
func (self *script) failed(ctx context.Context, handler interp.HandlerContext, made *note) error {
	flags := handler.Env.Get(shellFlagsName).String()
	if self.exitStatus.Load() != 0 {
		// a trap has ended the shell already
		return nil
	}
	key := self.executed.Load()<<20 | int64(self.noteCount())
	// what fails in a trap has none of its own, an exit with another status than 0 among it
	if (self.depthOf(handler.Env) == 0 || strings.Contains(flags, "E")) && !self.inTrap.Load() && self.failedAt.Swap(key) != key {
		self.trapStatus.Store(0)
		self.runTrap(ctx, handler, "ERR")
		if ended := self.trapStatus.Swap(0); ended != 0 {
			// the interpreter forgets what a trap ended with, but for set -e
			self.exitStatus.Store(ended)
			self.quietly(ctx, "set -e")
			return nil
		}
		self.failedAt.Store(self.executed.Load()<<20 | int64(self.noteCount()))
	}
	if strings.Contains(flags, "e") {
		if exitTrapOf(ctx, handler) != nil {
			// set -e ends the trap here, and the shell with what failed
			self.trapStatus.Store(int32(handler.LastExitStatus) + 1)
			return nil
		}
		// set -e ends the shell right after this
		if status, ok := self.runExitTrap(ctx, handler, handler.LastExitStatus); ok {
			if handler.Env.Get("BASH_SUBSHELL").String() == "0" {
				// the interpreter forgets this one too, and ends with what failed
				self.exitStatus.Store(int32(status) + 1)
			}
			return self.native(ctx, "exit", strconv.Itoa(status))
		}
	}
	return nil
}

func (self *script) noteCount() int {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	return len(self.notes)
}

// Runs a trap's text in the shell that calls. $? is what it was.
func (self *script) runTrap(ctx context.Context, handler interp.HandlerContext, signal string) error {
	variable := handler.Env.Get(shellTrapName + signal)
	if variable.String() == "" || self.inTrap.Load() {
		return nil
	}
	self.inTrap.Store(true)
	defer self.inTrap.Store(false)
	place := self.place()
	defer self.setPlace(place)
	if strings.Contains(variable.String(), "BASH_COMMAND") {
		self.assign(ctx, "BASH_COMMAND", place.text)
	}
	before := map[string]string{"EXIT": "exit trap", "ERR": "error trap", "DEBUG": "debug trap", "RETURN": "return trap"}[signal]
	return self.evaluate(ctx, handler, variable.String(), place, cmpOr(before, "trap"))
}

// A trap of EXIT that runs.
type exitTrap struct {
	// The level of the shell that it is of. Each ( ) of a script with a trap has one more than what is around it.
	level string
	// What $? was as it began: an exit without a number ends the shell with that.
	before int
}

type exitTrapKey struct{}

// The trap of EXIT of the shell that calls where that is what runs, else nil.
func exitTrapOf(ctx context.Context, handler interp.HandlerContext) *exitTrap {
	if running, ok := ctx.Value(exitTrapKey{}).(*exitTrap); ok && running.level == handler.Env.Get("BASH_SUBSHELL").String() {
		return running
	}
	return nil
}

// The trap of a shell's end, where before is $?. ok says that it ended the shell itself, with status.
func (self *script) runExitTrap(ctx context.Context, handler interp.HandlerContext, before int) (status int, ok bool) {
	level := handler.Env.Get("BASH_SUBSHELL").String()
	// the interpreter takes an exit with another status than 0 for a failure too, and asks once more
	if handler.Env.Get(shellTrapName+"EXIT").String() == "" || self.inTrap.Load() || level == "0" && self.exitTrapRan.Load() {
		return 0, false
	}
	running := &exitTrap{level: level, before: before}
	self.trapStatus.Store(0)
	_ = self.runTrap(context.WithValue(ctx, exitTrapKey{}, running), handler, "EXIT")
	self.quietly(ctx, "unset "+shellTrapName+"EXIT")
	ended := self.trapStatus.Swap(0)
	if running.level == "0" {
		self.exitTrapRan.Store(true)
		if ended == 0 && self.runner.Exited() && strings.Contains(handler.Env.Get(shellFlagsName).String(), "e") {
			// a word that can't be expanded, which without set -e ends the trap alone
			ended = 1 + 1
		}
	}
	return int(ended) - 1, ended != 0
}

func (self *script) enterFunction(ctx context.Context, handler interp.HandlerContext, name string, function *note, caller *note) {
	names := append([]string{name}, handler.Env.Get("FUNCNAME").List...)
	if len(names) == 1 && !self.fromWords && !self.fromInput {
		names = append(names, "main")
	}
	lines := append([]string{strconv.Itoa(int(caller.line))}, handler.Env.Get("BASH_LINENO").List...)
	sources := append([]string{function.source}, handler.Env.Get("BASH_SOURCE").List...)
	self.quietly(ctx, fmt.Sprintf("local -a FUNCNAME=%s BASH_LINENO=%s BASH_SOURCE=%s\nlocal %s=%d", quotedList(names), quotedList(lines), quotedList(sources), shellDepthName, self.depthOf(handler.Env)+1))
}

// Words as an array's values.
func quotedList(words []string) string {
	quoted := []string{}
	for _, word := range words {
		quoted = append(quoted, quoteSource(word))
	}
	return "(" + strings.Join(quoted, " ") + ")"
}

// Says how long a command took, by TIMEFORMAT. How much of it a processor worked isn't known.
func (self *script) sayTimes(handler interp.HandlerContext, took time.Duration, isShort bool) {
	layout := "\nreal\t%3lR\nuser\t%3lU\nsys\t%3lS"
	if given := handler.Env.Get("TIMEFORMAT"); given.IsSet() {
		layout = given.String()
	}
	if isShort {
		layout = "real %2R\nuser %2U\nsys %2S"
	}
	if layout == "" {
		return
	}
	out := strings.Builder{}
	for i := 0; i < len(layout); i++ {
		if layout[i] != '%' || i+1 == len(layout) {
			out.WriteByte(layout[i])
			continue
		}
		i += 1
		digits, isLong := 3, false
		if '0' <= layout[i] && layout[i] <= '9' && i+1 < len(layout) {
			digits = min(3, int(layout[i]-'0'))
			i += 1
		}
		if layout[i] == 'l' && i+1 < len(layout) {
			isLong = true
			i += 1
		}
		seconds := 0.0
		switch layout[i] {
		case '%':
			out.WriteByte('%')
			continue
		case 'P':
			out.WriteString("0.00")
			continue
		case 'R':
			seconds = took.Seconds()
		case 'U', 'S':
		default:
			self.complain(handler.Stderr, fmt.Sprintf("%sTIMEFORMAT: `%c': invalid format character", self.place().before(), layout[i]))
			return
		}
		if isLong {
			minutes := math.Floor(seconds / 60)
			fmt.Fprintf(&out, "%.0fm%.*fs", minutes, digits, seconds-60*minutes)
		} else {
			fmt.Fprintf(&out, "%.*f", digits, seconds)
		}
	}
	fmt.Fprintf(handler.Stderr, "%s\n", out.String())
}

// Runs a text with eval, prepared as a script's own is. before stands after the script's name in what bash says of the
// text itself.
func (self *script) evaluate(ctx context.Context, handler interp.HandlerContext, text string, place *note, before string) error {
	lines, mistake, refused := self.readText(text, place, place.source)
	if refused != "" {
		self.complain(handler.Stderr, self.name+": "+refused)
		return interp.ExitStatus(StatusUsage)
	}
	var err error
	if lines != "" {
		err = self.native(ctx, "eval", lines)
	}
	if mistake != nil {
		self.sayMistake(plainWriter(handler.Stderr), self.name+": "+before+": ", mistake, place.line-1)
		return interp.ExitStatus(StatusUsage)
	}
	return err
}

// A text that the interpreter's eval or source is given, printed again with our own commands in it.
func (self *script) readText(text string, place *note, source string) (printed string, mistake *syntaxMistake, refused string) {
	key := fmt.Sprintf("%d\x00%s\x00%s", place.line, source, text)
	self.noteLock.Lock()
	known, ok := self.texts[key]
	self.noteLock.Unlock()
	if ok {
		return known, nil, ""
	}
	made := &preparer{script: self, line: place.line - 1, source: source, functionSource: source, printed: true}
	statements, mistake, refused := self.readStatements(made, text)
	if refused != "" {
		return "", nil, refused
	}
	out := &strings.Builder{}
	printer := syntax.NewPrinter()
	for i, statement := range statements {
		joins := 0 < i && startsOnLineOf(statements[i-1], statement)
		for _, one := range made.statements([]*syntax.Stmt{statement}) {
			text := &strings.Builder{}
			if err := printer.Print(text, &syntax.File{Stmts: []*syntax.Stmt{one}}); err != nil {
				return "", nil, err.Error()
			}
			line := strings.TrimSuffix(text.String(), "\n")
			switch {
			case out.Len() == 0:
			case joins && !strings.Contains(out.String(), "\n") && !strings.HasSuffix(out.String(), "&"):
				out.WriteString("; ")
			case joins && strings.HasSuffix(out.String(), "&"):
				out.WriteString(" ")
			default:
				out.WriteString("\n")
			}
			out.WriteString(line)
			joins = true
		}
	}
	if made.missing != "" {
		return "", nil, made.missing
	}
	printed = out.String()
	if mistake == nil && len(printed) < 64*1024 {
		self.noteLock.Lock()
		if self.texts == nil || 256 < len(self.texts) {
			self.texts = map[string]string{}
		}
		self.texts[key] = printed
		self.noteLock.Unlock()
	}
	return printed, mistake, ""
}

// [[ ]] but for what the interpreter compares itself.
func (self *script) condition(ctx context.Context, handler interp.HandlerContext, made *note, words []string) error {
	if self.uses.traces && strings.Contains(handler.Env.Get(shellFlagsName).String(), "x") {
		shown := []string{}
		for _, word := range words {
			if strings.HasPrefix(word, "\x03") {
				word = self.untagged(word)
			} else if word == "" {
				word = "''"
			}
			shown = append(shown, word)
		}
		self.complain(handler.Stderr, self.tracePrompt()+"[[ "+strings.Join(shown, " ")+" ]]")
	}
	call := self.newCall(ctx, append([]string{"[["}, words...))
	judge := self.conditionOf(ctx, call)
	if len(words) == 1 {
		return statusError(int(arithmeticTruth(words[0] == "")))
	}
	if len(words) == 2 {
		return statusError(1 - int(arithmeticTruth(judge.unaryTest(words[0][1], words[1]))))
	}
	left, operator, right := words[0], words[1], words[2]
	switch operator {
	case "=~":
		return self.matches(ctx, handler, left, right)
	case "<":
		return statusError(1 - int(arithmeticTruth(left < right)))
	case ">":
		return statusError(1 - int(arithmeticTruth(left > right)))
	case "-nt", "-ot", "-ef":
		return statusError(1 - int(arithmeticTruth(judge.compareFiles(left, operator, right))))
	}
	numbers := [2]int64{}
	for i, word := range []string{left, right} {
		value, err := self.arithmetic(handler.Env, ctx).evaluate(word)
		if err != nil {
			return self.arithmeticFailure(ctx, handler, made, "[[: ", err)
		}
		numbers[i] = value
	}
	return statusError(1 - int(arithmeticTruth(holdsBetween(numbers[0], operator, numbers[1]))))
}

// [[ value =~ expression ]], whose expression is tagged, since what is quoted in it means itself.
func (self *script) matches(ctx context.Context, handler interp.HandlerContext, value string, tagged string) error {
	expression := strings.Builder{}
	for _, part := range taggedParts(tagged) {
		if part.open {
			expression.WriteString(part.text)
		} else {
			expression.WriteString(regexp.QuoteMeta(part.text))
		}
	}
	if !isExpression(expression.String()) {
		return interp.ExitStatus(StatusUsage)
	}
	compiled, err := regexArgs{kind: regexExtended, ignoreCase: self.hasOption(handler.Env, "nocasematch"), bytes: self.bytes, ctx: ctx, settings: self.settings}.compile(expression.String())
	if err != nil {
		return interp.ExitStatus(StatusUsage)
	}
	places := compiled.FindSubmatchIndex([]byte(value))
	quoted := []string{}
	for at := 0; at < len(places); at += 2 {
		one := ""
		if 0 <= places[at] {
			one = value[places[at]:places[at+1]]
		}
		quoted = append(quoted, quoteSource(one))
	}
	self.quietly(ctx, "BASH_REMATCH=("+strings.Join(quoted, " ")+")")
	return statusError(int(arithmeticTruth(places == nil)))
}

// Whether an extended expression is one: nothing repeated at its beginning, and each count closed.
func isExpression(text string) bool {
	begins := true
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i += 1
		case '[':
			end := strings.IndexByte(text[min(i+2, len(text)):], ']')
			if end < 0 {
				return false
			}
			for i += 2 + end; i+1 < len(text) && text[i-1] == ':' && text[i+1] != ']'; {
				// the end of a class such as [:digit:]
				next := strings.IndexByte(text[i+1:], ']')
				if next < 0 {
					return false
				}
				i += 1 + next
			}
		case '*', '+', '?':
			if begins {
				return false
			}
		case '{':
			if end := strings.IndexByte(text[i:], '}'); end < 0 && i+1 < len(text) && isDigits(text[i+1:i+2]) {
				return false
			}
		case '(', '|':
			begins = true
			continue
		}
		begins = false
	}
	return true
}

func (self *script) conditionOf(ctx context.Context, call *Call) *condition {
	return &condition{ctx: ctx, call: call, words: call.Args, variable: func(name string) bool { return self.isSet(call.environ, name) }, option: func(name string) bool { return self.setOption(call.environ, name) }}
}

// Whether a name has a value, an element of an array too.
func (self *script) isSet(environ expand.Environ, name string) bool {
	base, subscript, indexed := strings.Cut(name, "[")
	_, variable := environ.Get(base).Resolve(environ)
	if !indexed {
		switch variable.Kind {
		case expand.Indexed:
			_, ok := elementOf(variable, 0)
			return ok
		case expand.Associative:
			_, ok := variable.Map["0"]
			return ok
		}
		return variable.IsSet()
	}
	subscript = strings.TrimSuffix(subscript, "]")
	switch variable.Kind {
	case expand.Associative:
		if subscript == "@" || subscript == "*" {
			return 0 < len(variable.Map)
		}
		_, ok := variable.Map[strings.Trim(subscript, `"'`)]
		return ok
	case expand.Indexed:
		if subscript == "@" || subscript == "*" {
			return 0 < len(variable.List)
		}
		index, err := self.arithmetic(environ, nil).evaluate(subscript)
		if err != nil {
			return false
		}
		_, ok := elementOf(variable, index)
		return ok
	}
	return variable.IsSet() && subscript == "0"
}

// Whether a stream of the call's, 0 to 2, is the person's own terminal, and no file or pipe that stands in its place.
func (self *Call) IsTerminal(number int64) bool { return self.shell.isTerminal(self, number) }

// Whether a script's input or output is a terminal: only where the person's own is given to it.
func (self *shell) isTerminal(call *Call, number int64) bool {
	var stream any
	switch number {
	case 0:
		stream = call.Stdin
	case 1:
		stream = call.Stdout
	case 2:
		stream = call.Stderr
	}
	switch watched := stream.(type) {
	case *watchedOutput:
		stream = watched.writer
	case *watchedErrors:
		stream = watched.writer
	}
	if self.columns != nil {
		switch inner := stream.(type) {
		case *budgetWriter:
			stream = inner.writer
		case *sharedInput:
			stream = inner.reader
		}
		return number < int64(len(self.terminals)) && 0 <= number && stream != nil && stream == self.terminals[number]
	}
	file, ok := stream.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&fs.ModeCharDevice != 0
}

// The streams of a coprocess: what it reads and what writes there, what reads its output and what it writes to.
func (self *script) coprocess(step string, words []string, same error) error {
	numbers := []int{}
	for _, word := range words {
		number, _ := strconv.Atoi(word)
		numbers = append(numbers, number)
	}
	if step != "open" {
		for _, at := range []int{0, 3} {
			if one := self.streams.put(numbers[at], nil); one != nil {
				_ = one.shared.release()
			}
		}
		return same
	}
	for _, pair := range [][2]int{{0, 1}, {2, 3}} {
		reader, writer, err := newStreams()
		if err != nil {
			return err
		}
		self.streams.put(numbers[pair[0]], reader)
		self.streams.put(numbers[pair[1]], writer)
	}
	return nil
}
