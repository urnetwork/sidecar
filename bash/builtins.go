package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// A call of one of bash's own commands. The interpreter has most of them too, with other words and fewer options: what a
// builtin changes of the shell goes through the interpreter's, after its words were judged as bash does.
type builtinCall struct {
	*script
	ctx     context.Context
	handler interp.HandlerContext
	made    *note
	name    string
	words   []string
	// Something that it wrote went to a pipe without a reader (unread_pipe.go).
	isUnread bool
}

var shellBuiltins map[string]func(call *builtinCall) error

func init() {
	shellBuiltins = map[string]func(call *builtinCall) error{
		"alias": (*builtinCall).passOn, "bg": (*builtinCall).noJobs, "fg": (*builtinCall).noJobs, "bind": (*builtinCall).nothing, "break": (*builtinCall).leaveLoop, "continue": (*builtinCall).leaveLoop,
		"builtin": (*builtinCall).runBuiltin, "caller": (*builtinCall).caller, "cd": (*builtinCall).changeFolder, "command": (*builtinCall).runCommandWord, "compgen": (*builtinCall).nothing,
		"complete": (*builtinCall).nothing, "compopt": (*builtinCall).nothing, "dirs": (*builtinCall).folders, "disown": (*builtinCall).passOn, "enable": (*builtinCall).enable, "eval": (*builtinCall).eval,
		"exec": (*builtinCall).exec, "exit": (*builtinCall).exit, "fc": (*builtinCall).nothing, "getopts": (*builtinCall).getopts, "hash": (*builtinCall).hash, "help": (*builtinCall).passOn,
		"history": (*builtinCall).nothing, "jobs": (*builtinCall).passOn, "kill": (*builtinCall).kill, "logout": (*builtinCall).logout, "mapfile": (*builtinCall).mapfile, "readarray": (*builtinCall).mapfile,
		"popd": (*builtinCall).popFolder, "pushd": (*builtinCall).pushFolder, "pwd": (*builtinCall).showFolder, "read": (*builtinCall).read, "return": (*builtinCall).leaveFunction,
		"set": (*builtinCall).set, "shift": (*builtinCall).shift, "shopt": (*builtinCall).shopt, "source": (*builtinCall).source, ".": (*builtinCall).source, "suspend": (*builtinCall).suspend,
		"times": (*builtinCall).times, "trap": (*builtinCall).trap, "type": (*builtinCall).typeOf, "ulimit": (*builtinCall).ulimit, "umask": (*builtinCall).umask, "unalias": (*builtinCall).passOn,
		"unset": (*builtinCall).unsetNames, "wait": (*builtinCall).wait,
	}
}

// Commands of bash's own that are programs too, and do the same as those but for their words of failure.
var builtinPrograms = map[string]Command{"echo": echo, "printf": formatWords, "true": answers(0), "false": answers(1), "test": testBuiltin, "[": testBuiltin}

func isShellBuiltin(name string) bool {
	return shellBuiltins[name] != nil || builtinPrograms[name] != nil
}

func (self *script) builtin(ctx context.Context, made *note, name string, words []string) error {
	if command := builtinPrograms[name]; command != nil {
		if name == "printf" && 0 < len(words) && strings.HasPrefix(words[0], "-v") {
			call := &builtinCall{script: self, ctx: ctx, handler: interp.HandlerCtx(ctx), made: made, name: name, words: words}
			return call.finish(call.printInto())
		}
		call := self.newCall(ctx, append([]string{name}, words...))
		call.builtin = made.before() + name + ": "
		return self.runPlain(ctx, made, call, command)
	}
	call := &builtinCall{script: self, ctx: ctx, handler: interp.HandlerCtx(ctx), made: made, name: name, words: words}
	return call.finish(shellBuiltins[name](call))
}

// printf -v name.
func (self *builtinCall) printInto() error {
	given, words, err := self.options("v:")
	if err != nil {
		return err
	}
	name := optionValue(given, "v", "")
	base, _, _ := strings.Cut(name, "[")
	if !isVariableName(base) {
		return self.fail(StatusUsage, "`%s': not a valid identifier", name)
	}
	if len(words) == 0 {
		return self.usage()
	}
	out := &strings.Builder{}
	call := self.newCall(self.ctx, append([]string{"printf", "--"}, words...))
	call.Stdout, call.builtin = out, self.made.before()+"printf: "
	status := formatWords(self.ctx, call)
	if self.quietly(self.ctx, name+"="+quoteSource(out.String())) != nil {
		status = 1
	}
	return statusError(status)
}

// Runs a builtin that touches no file.
func (self *script) runPlain(ctx context.Context, made *note, call *Call, command Command) error {
	stdout := call.Stdout
	output, said := &watchedOutput{writer: call.Stdout, stop: func() {}}, &watchedOutput{writer: call.Stderr, stop: func() {}}
	call.Stdout, call.Stderr = output, said
	status := command(ctx, call)
	if err := ctx.Err(); err != nil {
		return err
	}
	if output.isBroken() || said.isBroken() {
		return self.endUnread(ctx, interp.HandlerCtx(ctx), made, call.Name)
	}
	if closed, ok := stdout.(*closedStream); ok && call.Name != "test" && call.Name != "[" && call.Name != "true" && call.Name != "false" && closed.wasTried() {
		fmt.Fprintf(call.Stderr, "%swrite error: %s\n", call.builtin, errBadStream)
		status = 1
	}
	return statusError(status)
}

func (self *builtinCall) print(format string, values ...any) {
	self.write(self.handler.Stdout, fmt.Sprintf(format, values...))
}

// Says what is wrong after the builtin's name, and fails.
func (self *builtinCall) fail(status int, format string, values ...any) error {
	self.complain(self.handler.Stderr, self.made.before()+self.name+": "+fmt.Sprintf(format, values...))
	return statusError(status)
}

var builtinUsages = map[string]string{
	"cd": "cd [-L|[-P [-e]] [-@]] [dir]", "pwd": "pwd [-LP]", "wait": "wait [-fn] [-p var] [id ...]", "unset": "unset [-f] [-v] [-n] [name ...]", "source": "source filename [arguments]", ".": ". filename [arguments]",
	"read":    "read [-ers] [-a array] [-d delim] [-i text] [-n nchars] [-N nchars] [-p prompt] [-t timeout] [-u fd] [name ...]",
	"mapfile": "mapfile [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]", "readarray": "readarray [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]",
	"set": "set [-abefhkmnptuvxBCEHPT] [-o option-name] [--] [-] [arg ...]", "shopt": "shopt [-pqsu] [-o] [optname ...]", "trap": "trap [-lp] [[arg] signal_spec ...]", "getopts": "getopts optstring name [arg ...]",
	"kill": "kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]", "type": "type [-afptP] name [name ...]", "command": "command [-pVv] command [arg ...]",
	"hash": "hash [-lr] [-p pathname] [-dt] [name ...]", "umask": "umask [-p] [-S] [mode]", "exec": "exec [-cl] [-a name] [command [argument ...]] [redirection ...]", "dirs": "dirs [-clpv] [+N] [-N]",
	"pushd": "pushd [-n] [+N | -N | dir]", "popd": "popd [-n] [+N | -N]", "ulimit": "ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]", "enable": "enable [-a] [-dnps] [-f filename] [name ...]", "caller": "caller [expr]",
	"printf": "printf [-v var] format [arguments]", "declare": "declare [-aAfFgiIlnrtux] [name[=value] ...] or declare -p [-aAfFilnrtux] [name ...]", "typeset": "typeset [-aAfFgiIlnrtux] name[=value] ... or typeset -p [-aAfFilnrtux] [name ...]",
	"local": "local [option] name[=value] ...", "export": "export [-fn] [name[=value] ...] or export -p", "readonly": "readonly [-aAf] [name[=value] ...] or readonly -p", "exit": "exit [n]", "return": "return [n]",
}

func (self *builtinCall) usage() error {
	self.complain(self.handler.Stderr, self.name+": usage: "+builtinUsages[self.name])
	return statusError(StatusUsage)
}

func (self *builtinCall) invalid(option string) error {
	self.fail(StatusUsage, "%s: invalid option", option)
	return self.usage()
}

// Reads options of one letter each as bash's builtins do: up to the first word that is none. A letter with ":" after it
// takes a value. The error is what the builtin ends with after a mistake.
func (self *builtinCall) options(letters string) (given []option, words []string, err error) {
	words = self.words
	for 0 < len(words) {
		word := words[0]
		if word == "--" {
			return given, words[1:], nil
		}
		if len(word) < 2 || word[0] != '-' {
			break
		}
		words = words[1:]
		for i := 1; i < len(word); i++ {
			at := strings.IndexByte(letters, word[i])
			if at < 0 || word[i] == ':' {
				return nil, nil, self.invalid("-" + word[i:i+1])
			}
			one := option{name: word[i : i+1]}
			if at+1 < len(letters) && letters[at+1] == ':' {
				if one.value = word[i+1:]; one.value == "" {
					if len(words) == 0 {
						self.fail(StatusUsage, "-%s: option requires an argument", one.name)
						return nil, nil, self.usage()
					}
					one.value, words = words[0], words[1:]
				}
				i = len(word)
			}
			given = append(given, one)
		}
	}
	return given, words, nil
}

func hasOption(given []option, name string) bool {
	return slices.ContainsFunc(given, func(one option) bool { return one.name == name })
}

func optionValue(given []option, name string, otherwise string) string {
	for _, one := range slices.Backward(given) {
		if one.name == name {
			return one.value
		}
	}
	return otherwise
}

func (self *builtinCall) passOn() error {
	err := self.native(self.ctx, append([]string{self.name}, self.words...)...)
	// the interpreter writes this itself and tells of no failure
	self.isUnread = self.name == "help" && isReaderGone(plainWriter(self.handler.Stdout))
	return err
}

func (*builtinCall) nothing() error { return nil }

func (self *builtinCall) noJobs() error { return self.fail(1, "no job control") }

func (self *builtinCall) suspend() error { return self.fail(1, "cannot suspend: no job control") }

func (self *builtinCall) logout() error { return self.fail(1, "not login shell: use `exit'") }

func (self *builtinCall) times() error {
	self.print("0m0.000s 0m0.000s\n0m0.000s 0m0.000s\n")
	return nil
}

func (self *builtinCall) ulimit() error {
	if _, _, err := self.options("SHabcdefiklmnpqrstuvxPRT"); err != nil {
		return err
	}
	self.print("unlimited\n")
	return nil
}

// A number as exit, return, shift and break take it.
func wholeNumber(word string) (int, bool) {
	value, err := strconv.ParseInt(strings.Trim(word, " \t\n"), 10, 64)
	return int(value), err == nil
}

func (self *builtinCall) exit() error {
	words := self.words
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	status := self.handler.LastExitStatus
	if 0 < len(words) {
		number, ok := wholeNumber(words[0])
		if !ok {
			self.fail(StatusUsage, "%s: numeric argument required", words[0])
			number, words = StatusUsage, words[:1]
		}
		if 1 < len(words) {
			self.fail(1, "too many arguments")
			return self.discard(self.ctx)
		}
		status = number & 0xff
	}
	return self.end(status)
}

// Ends the shell that calls, after its trap.
func (self *builtinCall) end(status int) error {
	if self.inTrap.Load() {
		self.trapStatus.Store(int32(status) + 1)
	} else if self.handler.Env.Get(shellTrapName+"EXIT").String() != "" {
		self.setStatus(self.ctx, status)
		if ended, ok := self.runExitTrap(self.ctx, self.handler); ok {
			status = ended
		}
	}
	self.substituted.Store(int32(status))
	return self.leave(self.ctx, self.handler, status)
}

func (self *builtinCall) leaveFunction() error {
	words := self.words
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	status := self.handler.LastExitStatus
	if 0 < len(words) {
		number, ok := wholeNumber(words[0])
		if !ok {
			self.fail(StatusUsage, "%s: numeric argument required", words[0])
			number, words = StatusUsage, words[:1]
		}
		if 1 < len(words) {
			self.fail(1, "too many arguments")
			return self.discard(self.ctx)
		}
		status = number & 0xff
	}
	self.runTrap(self.ctx, self.handler, "RETURN")
	self.refused.Store(false)
	err := self.native(self.ctx, "return", strconv.Itoa(status))
	if self.refused.Swap(false) {
		return statusError(StatusUsage)
	}
	return err
}

func (self *builtinCall) leaveLoop() error {
	words := self.words
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		return self.native(self.ctx, self.name)
	}
	number, ok := wholeNumber(words[0])
	switch {
	case !ok:
		self.fail(1, "%s: numeric argument required", words[0])
		return self.end(128)
	case 1 < len(words):
		self.fail(1, "too many arguments")
		return self.discard(self.ctx)
	case number <= 0:
		self.fail(1, "%s: loop count out of range", words[0])
		self.native(self.ctx, "break", "1000000")
		return statusError(1)
	}
	return self.native(self.ctx, self.name, strconv.Itoa(number))
}

func (self *builtinCall) shift() error {
	words := self.words
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		return self.native(self.ctx, "shift")
	}
	number, ok := wholeNumber(words[0])
	switch {
	case !ok:
		return self.fail(1, "%s: numeric argument required", words[0])
	case 1 < len(words):
		self.fail(1, "too many arguments")
		return self.discard(self.ctx)
	case number < 0:
		return self.fail(1, "%s: shift count out of range", words[0])
	}
	return self.native(self.ctx, "shift", strconv.Itoa(number))
}

func (self *builtinCall) runBuiltin() error {
	words := self.words
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		return nil
	}
	if isShellBuiltin(words[0]) {
		return self.builtin(self.ctx, self.made, words[0], words[1:])
	}
	if words[0] == ":" {
		return nil
	}
	return self.fail(1, "%s: not a shell builtin", words[0])
}

// command name: the command without a function of that name, or with -v and -V what it is.
func (self *builtinCall) runCommandWord() error {
	given, words, err := self.options("pvV")
	if err != nil {
		return err
	}
	if len(words) == 0 {
		return nil
	}
	if !hasOption(given, "v") && !hasOption(given, "V") {
		return self.script.exec(self.ctx, words)
	}
	missing := 0
	for _, word := range words {
		found := self.found(word, false)
		if len(found) == 0 {
			missing += 1
			if hasOption(given, "V") {
				self.fail(1, "%s: not found", word)
			}
			continue
		}
		if hasOption(given, "V") {
			self.print("%s\n", found[0].described(word))
			continue
		}
		switch found[0].kind {
		case "file":
			self.print("%s\n", found[0].path)
		case "alias":
			self.print("alias %s\n", word)
		default:
			self.print("%s\n", word)
		}
	}
	if missing == len(words) {
		return statusError(1)
	}
	return nil
}

// What a name means to the shell.
type meaning struct {
	// alias, keyword, function, builtin or file, as type -t says.
	kind string
	path string
	text string
}

func (self meaning) described(name string) string {
	switch self.kind {
	case "keyword":
		return name + " is a shell keyword"
	case "function":
		return name + " is a function\n" + strings.TrimSuffix(self.text, "\n")
	case "builtin":
		return name + " is a shell builtin"
	case "alias":
		return name + " is aliased to `" + self.text + "'"
	}
	return name + " is " + self.path
}

func (self *script) functionOf(name string) *note {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	return self.nameFunctions[name]
}

// All that a name means, in the order the shell looks.
func (self *builtinCall) found(name string, all bool) []meaning {
	found := []meaning{}
	if slices.Contains(reservedWords, name) {
		found = append(found, meaning{kind: "keyword"})
	}
	if made := self.functionOf(name); made != nil {
		found = append(found, meaning{kind: "function", text: made.text})
	}
	if isShellBuiltin(name) || name == ":" || slices.Contains([]string{"declare", "typeset", "local", "export", "readonly", "let"}, name) {
		found = append(found, meaning{kind: "builtin"})
	}
	if !all && 0 < len(found) {
		return found
	}
	call := self.newCall(self.ctx, []string{name})
	if strings.Contains(name, "/") {
		if self.commands[commandName(name)] != nil && commandName(name) != name {
			return append(found, meaning{kind: "file", path: name})
		}
		if info, err := call.Files.Stat(self.ctx, call.Path(name)); err == nil && info.Mode()&0o111 != 0 && !info.IsDir() {
			return append(found, meaning{kind: "file", path: name})
		}
		return found
	}
	for _, place := range self.placesOnPath(self.ctx, call, name) {
		found = append(found, meaning{kind: "file", path: place})
	}
	return found
}

func (self *builtinCall) typeOf() error {
	given, words, err := self.options("afptP")
	if err != nil {
		return err
	}
	all, status := hasOption(given, "a"), 0
	for _, word := range words {
		found := self.found(word, all || hasOption(given, "P"))
		if hasOption(given, "f") {
			found = slices.DeleteFunc(found, func(one meaning) bool { return one.kind == "function" })
		}
		if hasOption(given, "P") {
			found = slices.DeleteFunc(found, func(one meaning) bool { return one.kind != "file" })
		}
		if !all && 1 < len(found) {
			found = found[:1]
		}
		if len(found) == 0 {
			status = 1
			if !hasOption(given, "t") && !hasOption(given, "p") && !hasOption(given, "P") {
				self.fail(1, "%s: not found", word)
			}
			continue
		}
		for _, one := range found {
			switch {
			case hasOption(given, "t"):
				self.print("%s\n", one.kind)
			case hasOption(given, "p") || hasOption(given, "P"):
				if one.kind == "file" {
					self.print("%s\n", one.path)
				}
			default:
				self.print("%s\n", one.described(word))
			}
		}
	}
	return statusError(status)
}

func (self *builtinCall) hash() error {
	given, words, err := self.options("dlrtp:")
	if err != nil {
		return err
	}
	status := 0
	if hasOption(given, "p") || hasOption(given, "d") {
		return nil
	}
	for _, word := range words {
		if len(self.found(word, true)) == 0 {
			status = 1
			self.fail(1, "%s: not found", word)
		}
	}
	if len(words) == 0 && len(given) == 0 {
		self.print("hash: hash table empty\n")
	}
	return statusError(status)
}

// A builtin can't be turned off here: its program does the same.
func (self *builtinCall) enable() error {
	given, words, err := self.options("adnpsf:")
	if err != nil {
		return err
	}
	status := 0
	for _, word := range words {
		if !isShellBuiltin(word) && word != ":" {
			status = 1
			self.fail(1, "%s: not a shell builtin", word)
		}
	}
	if len(words) == 0 && !hasOption(given, "n") {
		for _, name := range ownBuiltins {
			self.print("enable %s\n", name)
		}
	}
	return statusError(status)
}

func (self *builtinCall) caller() error {
	names, lines, sources := self.handler.Env.Get("FUNCNAME").List, self.handler.Env.Get("BASH_LINENO").List, self.handler.Env.Get("BASH_SOURCE").List
	at, asked := 0, 0 < len(self.words)
	if asked {
		number, ok := wholeNumber(self.words[0])
		if !ok {
			self.fail(StatusUsage, "%s: invalid number", self.words[0])
			return self.usage()
		}
		at = number
	}
	source := "NULL"
	if at+1 < len(sources) {
		source = sources[at+1]
	}
	if len(lines) <= at {
		return statusError(1)
	}
	if !asked {
		self.print("%s %s\n", lines[0], source)
		return nil
	}
	if len(names) <= at+1 {
		return statusError(1)
	}
	self.print("%s %s %s\n", lines[at], names[at+1], source)
	return nil
}

func (self *builtinCall) eval() error {
	words := self.words
	if 0 < len(words) {
		if words[0] == "--" {
			words = words[1:]
		} else if 1 < len(words[0]) && words[0][0] == '-' {
			self.fail(StatusUsage, "%s: invalid option", words[0][:2])
			self.complain(self.handler.Stderr, "eval: usage: eval [arg ...]")
			return statusError(StatusUsage)
		}
	}
	text := strings.Join(words, " ")
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return self.evaluate(self.ctx, self.handler, text, self.made, "eval")
}

// source with command or builtin before it.
func (self *builtinCall) source() error {
	words := self.sourced(self.ctx, self.handler, self.made, self.name, self.words)
	if words[0] == "source" {
		return self.native(self.ctx, words...)
	}
	return self.script.exec(self.ctx, words)
}

// source and . stay the interpreter's, since only it can end a file at a return. They are given the file's text, made
// ready, as another name.
func (self *script) call(ctx context.Context, args []string) ([]string, error) {
	if args[0] != "source" && args[0] != "." {
		return args, nil
	}
	return self.sourced(ctx, interp.HandlerCtx(ctx), self.placeOf(ctx), args[0], args[1:]), nil
}

func (self *script) sourced(ctx context.Context, handler interp.HandlerContext, made *note, name string, words []string) []string {
	refuse := func(status int, lines ...string) []string {
		for _, line := range lines {
			self.complain(handler.Stderr, line)
		}
		return []string{hiddenMark + sayName, strconv.Itoa(status)}
	}
	if 0 < len(words) && words[0] == "--" {
		words = words[1:]
	}
	if len(words) == 0 {
		return refuse(StatusUsage, made.before()+name+": filename argument required", name+": usage: "+builtinUsages[name])
	}
	file := words[0]
	call := self.newCall(ctx, []string{name})
	whole := call.Path(file)
	if !strings.Contains(file, "/") {
		if place, ok := self.onPath(ctx, call, file); ok && !isCommandFolder(path.Dir(place)) {
			whole = call.Path(place)
		}
	}
	if info, err := self.files.Stat(ctx, whole); err == nil && info.IsDir() {
		return refuse(1, made.before()+name+": "+file+": is a directory")
	}
	text, err := call.scriptFile(ctx, whole)
	if err != nil {
		return refuse(1, made.before()+file+": "+errorText(err))
	}
	if strings.IndexByte(firstLine(text), 0) >= 0 {
		return refuse(StatusCannotRun, made.before()+name+": "+file+": cannot execute binary file")
	}
	self.hasSourced.Store(true)
	printed, mistake, refused := self.readText(text, &note{source: file, line: 1}, file)
	if refused != "" {
		return refuse(StatusUsage, file+": "+refused)
	}
	if self.uses.names {
		// "sourced" takes it off again
		self.sourceCount.Add(1)
		printed = "BASH_SOURCE=" + quotedList(append([]string{file}, handler.Env.Get("BASH_SOURCE").List...)) + "\n" + printed
	}
	if mistake != nil {
		// said once what stands before it has run
		out := &strings.Builder{}
		self.sayMistake(out, file+": ", mistake, 0)
		printed += "\n'" + hiddenMark + mistakeName + "' " + quoteSource(strings.TrimSuffix(out.String(), "\n"))
	}
	return append([]string{"source", hiddenMark + "S" + printed}, words[1:]...)
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}

func (self *builtinCall) exec() error {
	given, words, err := self.options("cla:")
	if err != nil {
		return err
	}
	_ = given
	if len(words) == 0 {
		return self.native(self.ctx, "exec")
	}
	call := self.newCall(self.ctx, words)
	if _, err := self.command(self.ctx, call, words[0]); err != nil {
		text, status := errorText(err), StatusCannotRun
		if err == errNoCommand {
			text, status = "not found", StatusNotFound
			if strings.Contains(words[0], "/") {
				text = "No such file or directory"
			}
		}
		if strings.Contains(words[0], "/") {
			self.complain(self.handler.Stderr, self.made.before()+words[0]+": "+text)
			if text != "not found" {
				self.fail(status, "%s: cannot execute: %s", words[0], text)
			}
		} else {
			self.fail(status, "%s: %s", words[0], text)
		}
		return self.end(status)
	}
	// the command takes the shell's place, whose trap is gone with it
	self.quietly(self.ctx, "unset "+shellTrapName+"EXIT")
	err = self.program(self.ctx, self.made, words)
	status := interp.ExitStatus(0)
	if err != nil && !errors.As(err, &status) {
		return err
	}
	return self.leave(self.ctx, self.handler, int(status))
}

func (self *builtinCall) changeFolder() error {
	given, words, err := self.options("LPe@")
	if err != nil {
		return err
	}
	if 1 < len(words) {
		return self.fail(1, "too many arguments")
	}
	target, shows := "", false
	switch {
	case len(words) == 0:
		variable := self.handler.Env.Get("HOME")
		if !variable.IsSet() {
			return self.fail(1, "HOME not set")
		}
		target = variable.String()
	case words[0] == "-":
		variable := self.handler.Env.Get("OLDPWD")
		if !variable.IsSet() {
			return self.fail(1, "OLDPWD not set")
		}
		target, shows = variable.String(), true
	default:
		target = words[0]
	}
	if target == "" {
		return nil
	}
	if !strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "./") && !strings.HasPrefix(target, "../") && target != "." && target != ".." {
		for _, folder := range strings.Split(self.handler.Env.Get("CDPATH").String(), ":") {
			if folder == "" {
				continue
			}
			whole := wholeName(cleanDir(self.handler.Dir), folder+"/"+target)
			if info, err := self.files.Stat(self.ctx, whole); err == nil && info.IsDir() {
				target, shows = whole, true
				break
			}
		}
	}
	physical := false
	for _, one := range given {
		physical = one.name == "P" || physical && one.name != "L"
	}
	whole, err := self.enterFolder(target, physical)
	if err != nil {
		return self.fail(1, "%s: %s", target, errorText(err))
	}
	if shows {
		self.print("%s\n", whole)
	}
	return nil
}

// Moves the shell to a folder, and answers its whole name.
func (self *builtinCall) enterFolder(target string, physical bool) (string, error) {
	whole := wholeName(cleanDir(self.handler.Dir), target)
	if physical {
		// a ".." after a link is of where the link leads
		if resolved, err := self.newCall(self.ctx, []string{self.name}).resolve(self.ctx, target, 0); err == nil {
			whole = resolved
		}
	}
	info, err := self.files.Stat(self.ctx, whole)
	switch {
	case err != nil:
		return "", err
	case !info.IsDir():
		return "", ErrNotDirectory
	case isLockedFolder(self.ctx, self.files, whole):
		return "", fs.ErrPermission
	}
	// $PWD may have been changed, and the shell knows better
	self.assign(self.ctx, "PWD", cleanDir(self.handler.Dir))
	return whole, self.native(self.ctx, "cd", whole)
}

func (self *builtinCall) showFolder() error {
	given, _, err := self.options("LP")
	if err != nil {
		return err
	}
	folder, physical := cleanDir(self.handler.Dir), false
	for _, one := range given {
		physical = one.name == "P"
	}
	if physical {
		folder = realName(self.ctx, self.files, folder)
	}
	self.print("%s\n", folder)
	return nil
}

func folderStack(environ expand.Environ) []string { return environ.Get(shellFoldersName).List }

func (self *builtinCall) keepFolders(folders []string) {
	quoted := []string{}
	for _, folder := range folders {
		quoted = append(quoted, quoteSource(folder))
	}
	self.quietly(self.ctx, shellFoldersName+"=("+strings.Join(quoted, " ")+")")
}

// A folder of the stack as dirs shows it, with ~ for the person's own.
func (self *builtinCall) shownFolder(folder string) string {
	home := self.handler.Env.Get("HOME").String()
	if home != "" && home != "/" && (folder == home || strings.HasPrefix(folder, home+"/")) {
		return "~" + folder[len(home):]
	}
	return folder
}

func (self *builtinCall) showFolders(folders []string) {
	shown := []string{}
	for _, folder := range folders {
		shown = append(shown, self.shownFolder(folder))
	}
	self.print("%s\n", strings.Join(shown, " "))
}

// The place of +N or -N in a stack, -1 for no such place.
func stackPlace(word string, count int) (place int, ok bool) {
	if len(word) < 2 || word[0] != '+' && word[0] != '-' || !isDigits(word[1:]) {
		return 0, false
	}
	number, _ := strconv.Atoi(word[1:])
	if word[0] == '-' {
		number = count - 1 - number
	}
	if number < 0 || count <= number {
		return -1, true
	}
	return number, true
}

func (self *builtinCall) folders() error {
	stack := append([]string{cleanDir(self.handler.Dir)}, folderStack(self.handler.Env)...)
	plain, lines, numbers, clears := false, false, false, false
	for _, word := range self.words {
		if place, ok := stackPlace(word, len(stack)); ok {
			if place < 0 {
				return self.fail(1, "%s: directory stack index out of range", word)
			}
			stack = stack[place : place+1]
			continue
		}
		for _, letter := range strings.TrimPrefix(word, "-") {
			switch letter {
			case 'l':
				plain = true
			case 'p':
				lines = true
			case 'v':
				lines, numbers = true, true
			case 'c':
				clears = true
			default:
				return self.invalid(word)
			}
		}
	}
	if clears {
		self.keepFolders(nil)
		return nil
	}
	if !lines {
		if plain {
			self.print("%s\n", strings.Join(stack, " "))
		} else {
			self.showFolders(stack)
		}
		return nil
	}
	for i, folder := range stack {
		if !plain {
			folder = self.shownFolder(folder)
		}
		if numbers {
			self.print("%2d  ", i)
		}
		self.print("%s\n", folder)
	}
	return nil
}

func (self *builtinCall) pushFolder() error {
	words, moves := self.words, true
	if 0 < len(words) && words[0] == "-n" {
		words, moves = words[1:], false
	}
	stack := append([]string{cleanDir(self.handler.Dir)}, folderStack(self.handler.Env)...)
	switch {
	case 1 < len(words):
		return self.fail(1, "too many arguments")
	case len(words) == 0:
		if len(stack) < 2 {
			return self.fail(1, "no other directory")
		}
		stack[0], stack[1] = stack[1], stack[0]
	default:
		place, ok := stackPlace(words[0], len(stack))
		switch {
		case ok && place < 0:
			return self.fail(1, "%s: directory stack index out of range", words[0])
		case ok:
			stack = append(slices.Clone(stack[place:]), stack[:place]...)
		case !moves:
			stack = slices.Insert(stack, 1, words[0])
		default:
			whole := wholeName(stack[0], words[0])
			stack = append([]string{whole}, stack...)
		}
	}
	if moves {
		if _, err := self.enterFolder(stack[0], false); err != nil {
			name := stack[0]
			if 0 < len(words) {
				name = words[0]
			}
			return self.fail(1, "%s: %s", name, errorText(err))
		}
	}
	self.keepFolders(stack[1:])
	self.showFolders(stack)
	return nil
}

func (self *builtinCall) popFolder() error {
	words, moves := self.words, true
	if 0 < len(words) && words[0] == "-n" {
		words, moves = words[1:], false
	}
	stack := append([]string{cleanDir(self.handler.Dir)}, folderStack(self.handler.Env)...)
	place := 0
	if 0 < len(words) {
		at, ok := stackPlace(words[0], len(stack))
		if !ok {
			self.fail(StatusUsage, "%s: invalid argument", words[0])
			return self.usage()
		}
		place = at
	}
	if len(stack) < 2 {
		return self.fail(1, "directory stack empty")
	}
	if place < 0 {
		return self.fail(1, "%s: directory stack index out of range", words[0])
	}
	if !moves && place == 0 {
		place = 1
	}
	stack = slices.Delete(slices.Clone(stack), place, place+1)
	if place == 0 {
		if _, err := self.enterFolder(stack[0], false); err != nil {
			return self.fail(1, "%s: %s", stack[0], errorText(err))
		}
	}
	self.keepFolders(stack[1:])
	self.showFolders(stack)
	return nil
}

func (self *builtinCall) umask() error {
	given, words, err := self.options("pS")
	if err != nil {
		return err
	}
	if 0 < len(words) && isDigits(words[0]) {
		if value, err := strconv.ParseUint(words[0], 8, 32); err != nil || 0o777 < value {
			return self.fail(1, "%s: octal number out of range", words[0])
		}
	}
	flags := []string{"umask"}
	for _, one := range given {
		flags = append(flags, "-"+one.name)
	}
	if err := self.native(self.ctx, append(flags, words...)...); err != nil || len(words) == 0 {
		return err
	}
	// a command asks for it by the variable
	return self.quietly(self.ctx, shellMaskName+"=$(umask)")
}

func (self *builtinCall) unsetNames() error {
	given, words, err := self.options("fvn")
	if err != nil {
		return err
	}
	if hasOption(given, "f") && hasOption(given, "v") {
		return self.fail(1, "cannot simultaneously unset a function and a variable")
	}
	flags := []string{"unset"}
	for _, one := range given {
		flags = append(flags, "-"+one.name)
	}
	status := 0
	for _, word := range words {
		base, subscript, indexed := strings.Cut(word, "[")
		variable := self.handler.Env.Get(base)
		if !hasOption(given, "f") {
			if variable.ReadOnly {
				status = 1
				self.fail(1, "%s: cannot unset: readonly variable", base)
				continue
			}
			if indexed && variable.Kind == expand.Indexed {
				if number, ok := wholeNumber(strings.TrimSuffix(subscript, "]")); ok && number < 0 {
					if _, ok := elementOf(variable, number); !ok {
						status = 1
						self.fail(1, "[%s: bad array subscript", subscript)
						continue
					}
				}
			}
		}
		if err := self.native(self.ctx, append(flags, word)...); err != nil {
			status = 1
		}
		if hasOption(given, "f") || !variable.IsSet() && !hasOption(given, "v") {
			self.noteLock.Lock()
			delete(self.nameFunctions, word)
			self.noteLock.Unlock()
		}
	}
	return statusError(status)
}

func (self *builtinCall) wait() error {
	given, words, err := self.options("fnp:")
	if err != nil {
		return err
	}
	if hasOption(given, "n") {
		return self.waitNext(words)
	}
	var last error
	for _, word := range words {
		if !strings.HasPrefix(word, "%") && !self.isJob(word) {
			if isDigits(word) {
				last = self.fail(StatusNotFound, "pid %s is not a child of this shell", word)
			} else {
				last = self.fail(1, "`%s': not a pid or valid job spec", word)
			}
			continue
		}
		last = self.native(self.ctx, "wait", word)
	}
	if len(words) == 0 {
		return self.native(self.ctx, "wait")
	}
	return last
}

// What $! answers of a job, which has a letter in front here.
func (self *builtinCall) isJob(word string) bool {
	digits, ok := strings.CutPrefix(word, "g")
	return ok && isDigits(digits)
}

// Waits for the job that ends first, and answers its status.
func (self *builtinCall) waitNext(words []string) error {
	self.quietly(self.ctx, shellFieldsName+"job=$!")
	count, _ := strconv.Atoi(strings.TrimPrefix(self.handler.Env.Get(shellFieldsName+"job").String(), "g"))
	for {
		running := false
		for number := 1; number <= count; number++ {
			job := "%" + strconv.Itoa(number)
			said := self.captured(func() { _ = self.native(self.ctx, "kill", "-0", job) })
			if strings.Contains(said, "no such job") {
				continue
			}
			if said != "" {
				return self.native(self.ctx, "wait", job)
			}
			running = true
		}
		if !running {
			return statusError(StatusNotFound)
		}
		select {
		case <-self.ctx.Done():
			return self.ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

// What the interpreter says while visit runs, which nobody else hears.
func (self *script) captured(visit func()) string {
	out := &strings.Builder{}
	self.capture.Store(out)
	defer self.capture.Store(nil)
	visit()
	return out.String()
}

func (self *builtinCall) set() error {
	if len(self.words) == 0 {
		return self.showVariables()
	}
	words := self.words
	flags := self.handler.Env.Get(shellFlagsName).String()
	pass := []string{}
	change := func(letter byte, on bool) {
		flags = strings.ReplaceAll(flags, string(letter), "")
		if on {
			flags += string(letter)
		}
		if strings.IndexByte("aenfux", letter) >= 0 {
			pass = append(pass, map[bool]string{true: "-", false: "+"}[on]+string(letter))
		}
	}
	keep := func() error {
		self.assign(self.ctx, shellFlagsName, sortedFlags(flags))
		if strings.Contains(flags, "x") {
			prompt := self.handler.Env.Get("PS4").String()
			self.prompt.Store(&prompt)
		}
		return nil
	}
	for 0 < len(words) {
		word := words[0]
		if word == "--" || word == "-" {
			if word == "-" {
				change('x', false)
				change('v', false)
			}
			keep()
			if word == "-" && len(words) == 1 {
				return self.native(self.ctx, append([]string{"set"}, pass...)...)
			}
			return self.native(self.ctx, append(append([]string{"set"}, pass...), append([]string{"--"}, words[1:]...)...)...)
		}
		if len(word) < 2 || word[0] != '-' && word[0] != '+' {
			break
		}
		words = words[1:]
		on := word[0] == '-'
		for i := 1; i < len(word); i++ {
			letter := word[i]
			if letter == 'o' {
				if len(words) == 0 {
					self.showOptions(flags, on)
					continue
				}
				name := words[0]
				words = words[1:]
				short, ok := longOptions[name]
				if !ok {
					return self.fail(StatusUsage, "%s: invalid option name", name)
				}
				if name == "pipefail" {
					pass = append(pass, map[bool]string{true: "-o", false: "+o"}[on], "pipefail")
					flags = strings.ReplaceAll(flags, "|", "")
					if on {
						flags += "|"
					}
					continue
				}
				if short != 0 {
					change(short, on)
				}
				continue
			}
			if strings.IndexByte("abefhkmnptuvxBCEHPT", letter) < 0 {
				return self.invalid(word[:1] + string(letter))
			}
			change(letter, on)
		}
	}
	keep()
	if 0 < len(words) {
		pass = append(append(pass, "--"), words...)
	}
	if len(pass) == 0 {
		return nil
	}
	return self.native(self.ctx, append([]string{"set"}, pass...)...)
}

// The options of set -o by name, with the letter of each, 0 for one that has none and does nothing here.
var longOptions = map[string]byte{"allexport": 'a', "braceexpand": 'B', "emacs": 0, "errexit": 'e', "errtrace": 'E', "functrace": 'T', "hashall": 'h', "histexpand": 'H', "history": 0, "ignoreeof": 0,
	"interactive-comments": 0, "keyword": 'k', "monitor": 'm', "noclobber": 'C', "noexec": 'n', "noglob": 'f', "nolog": 0, "notify": 'b', "nounset": 'u', "onecmd": 't', "physical": 'P', "pipefail": '|',
	"posix": 0, "privileged": 'p', "verbose": 'v', "vi": 0, "xtrace": 'x'}

// The letters of $- in bash's order. "|" stands for pipefail, which has none.
func sortedFlags(flags string) string {
	out := strings.Builder{}
	for _, letter := range "abefhikmnptuvxBCEHPT|cs" {
		if strings.ContainsRune(flags, letter) {
			out.WriteRune(letter)
		}
	}
	return out.String()
}

func (self *script) optionIsOn(flags string, name string) bool {
	letter := longOptions[name]
	return letter != 0 && strings.IndexByte(flags, letter) >= 0 || name == "interactive-comments"
}

func (self *script) setOption(environ expand.Environ, name string) bool {
	return self.optionIsOn(environ.Get(shellFlagsName).String(), name)
}

func (self *builtinCall) showOptions(flags string, plain bool) {
	names := []string{}
	for name := range longOptions {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		on := self.optionIsOn(flags, name)
		if plain {
			self.print("%-15s\t%s\n", name, map[bool]string{true: "on", false: "off"}[on])
		} else {
			self.print("set %so %s\n", map[bool]string{true: "-", false: "+"}[on], name)
		}
	}
}

// The variables of the shell with their values, as set shows them.
func (self *builtinCall) showVariables() error {
	names := map[string]expand.Variable{}
	self.handler.Env.Each(func(name string, value expand.Variable) bool {
		names[name] = value
		return true
	})
	sorted := []string{}
	for name, value := range names {
		if value.IsSet() && !strings.HasPrefix(name, shellPrivateName) && syntax.ValidName(name) {
			sorted = append(sorted, name)
		}
	}
	slices.Sort(sorted)
	for _, name := range sorted {
		value := names[name]
		switch value.Kind {
		case expand.Indexed, expand.Associative:
			self.print("%s=%s\n", name, listText(value))
		default:
			text := value.String()
			if strings.ContainsAny(text, " \t\n'\"\\|&;()<>!{}*[?]^$`") || strings.HasPrefix(text, "~") || strings.HasPrefix(text, "#") {
				text = quoteValue(text)
			}
			self.print("%s=%s\n", name, text)
		}
	}
	return nil
}

var shoptNames = []string{"autocd", "assoc_expand_once", "cdable_vars", "cdspell", "checkhash", "checkjobs", "checkwinsize", "cmdhist", "compat31", "compat32", "compat40", "compat41", "compat42", "compat43", "compat44",
	"complete_fullquote", "direxpand", "dirspell", "dotglob", "execfail", "expand_aliases", "extdebug", "extglob", "extquote", "failglob", "force_fignore", "globasciiranges", "globskipdots", "globstar", "gnu_errfmt",
	"histappend", "histreedit", "histverify", "hostcomplete", "huponexit", "inherit_errexit", "interactive_comments", "lastpipe", "lithist", "localvar_inherit", "localvar_unset", "login_shell", "mailwarn",
	"no_empty_cmd_completion", "nocaseglob", "nocasematch", "noexpand_translation", "nullglob", "patsub_replacement", "progcomp", "progcomp_alias", "promptvars", "restricted_shell", "shift_verbose", "sourcepath",
	"varredir_close", "xpg_echo"}

// Those that are on in a shell that begins.
var shoptOn = []string{"checkwinsize", "cmdhist", "complete_fullquote", "extquote", "force_fignore", "globasciiranges", "globskipdots", "hostcomplete", "interactive_comments", "patsub_replacement", "progcomp",
	"promptvars", "sourcepath"}

// Those that the interpreter does itself.
var shoptNative = []string{"dotglob", "expand_aliases", "extglob", "globstar", "lastpipe", "nocaseglob", "nullglob"}

func (self *builtinCall) shopt() error {
	given, words, err := self.options("pqsuo")
	if err != nil {
		return err
	}
	sets, unsets, quiet, prints := hasOption(given, "s"), hasOption(given, "u"), hasOption(given, "q"), hasOption(given, "p")
	if hasOption(given, "o") {
		return self.shoptLong(words, sets, unsets, quiet, prints)
	}
	if sets && unsets {
		return self.fail(1, "cannot set and unset shell options simultaneously")
	}
	kept := self.handler.Env.Get(shellOptionsName).String()
	isOn := func(name string) bool {
		if slices.Contains(shoptOn, name) {
			return !strings.Contains(kept, " -"+name+" ")
		}
		return strings.Contains(kept, " "+name+" ")
	}
	show := func(name string) {
		if quiet {
			return
		}
		if prints {
			self.print("shopt %s %s\n", map[bool]string{true: "-s", false: "-u"}[isOn(name)], name)
			return
		}
		self.print("%-15s\t%s\n", name, map[bool]string{true: "on", false: "off"}[isOn(name)])
	}
	if len(words) == 0 {
		for _, name := range shoptNames {
			if (!sets || isOn(name)) && (!unsets || !isOn(name)) {
				show(name)
			}
		}
		return nil
	}
	status := 0
	for _, name := range words {
		if !slices.Contains(shoptNames, name) {
			status = 1
			self.fail(1, "%s: invalid shell option name", name)
			continue
		}
		if !sets && !unsets {
			show(name)
			if !isOn(name) {
				status = 1
			}
			continue
		}
		word := name
		if slices.Contains(shoptOn, name) {
			word = "-" + name
		}
		kept = strings.ReplaceAll(kept, " "+word+" ", " ")
		if sets != (word != name) {
			kept += word + " "
		}
		if slices.Contains(shoptNative, name) {
			self.native(self.ctx, "shopt", map[bool]string{true: "-s", false: "-u"}[sets], name)
		}
		switch name {
		case "extglob":
			self.extended = sets
		case "nullglob":
			self.nullGlob = sets
		case "dotglob":
			self.dotGlob = sets
		}
	}
	if sets || unsets {
		self.assign(self.ctx, shellOptionsName, kept)
	}
	return statusError(status)
}

// shopt -o has set's options.
func (self *builtinCall) shoptLong(words []string, sets bool, unsets bool, quiet bool, prints bool) error {
	flags, status := self.handler.Env.Get(shellFlagsName).String(), 0
	if len(words) == 0 {
		if !quiet {
			self.showOptions(flags, !prints)
		}
		return nil
	}
	for _, name := range words {
		if _, ok := longOptions[name]; !ok {
			status = 1
			self.fail(1, "%s: invalid option name", name)
			continue
		}
		if sets || unsets {
			inner := *self
			inner.name, inner.words = "set", []string{map[bool]string{true: "-o", false: "+o"}[sets], name}
			inner.set()
			continue
		}
		on := self.optionIsOn(flags, name)
		if !on {
			status = 1
		}
		if prints {
			self.print("set %so %s\n", map[bool]string{true: "-", false: "+"}[on], name)
		} else if !quiet {
			self.print("%-15s\t%s\n", name, map[bool]string{true: "on", false: "off"}[on])
		}
	}
	return statusError(status)
}

// The signals by their numbers on Linux.
var signalNames = []string{"EXIT", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU",
	"URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS"}

// A signal's name and number by either. -1 is the number of one that only a trap knows.
func signalOf(word string) (name string, number int, ok bool) {
	if isDigits(word) {
		number, err := strconv.Atoi(word)
		if err != nil || len(signalNames) <= number {
			return "", 0, false
		}
		return signalNames[number], number, true
	}
	name = strings.TrimPrefix(strings.ToUpper(word), "SIG")
	if at := slices.Index(signalNames, name); 0 <= at {
		return name, at, true
	}
	if name == "ERR" || name == "DEBUG" || name == "RETURN" {
		return name, -1, true
	}
	return "", 0, false
}

func (self *builtinCall) trap() error {
	given, words, err := self.options("lp")
	if err != nil {
		return err
	}
	if hasOption(given, "l") {
		self.showSignals()
		return nil
	}
	shown := func(name string) string {
		if _, number, _ := signalOf(name); 0 < number {
			return "SIG" + name
		}
		return name
	}
	show := func(name string) {
		if variable := self.handler.Env.Get(shellTrapName + name); variable.IsSet() {
			self.print("trap -- %s %s\n", quoteValue(variable.String()), shown(name))
		}
	}
	if hasOption(given, "p") || len(words) == 0 {
		if len(words) == 0 {
			for _, name := range append(slices.Clone(signalNames), "DEBUG", "ERR", "RETURN") {
				show(name)
			}
			return nil
		}
		status := 0
		for _, word := range words {
			name, _, ok := signalOf(word)
			if !ok {
				status = 1
				self.fail(1, "%s: invalid signal specification", word)
				continue
			}
			show(name)
		}
		return statusError(status)
	}
	text, resets := words[0], false
	if len(words) == 1 {
		// one word is a signal to be as it was
		if _, _, ok := signalOf(words[0]); !ok {
			self.complain(self.handler.Stderr, "trap: usage: "+builtinUsages["trap"])
			return statusError(StatusUsage)
		}
		resets = true
	} else {
		words = words[1:]
		resets = text == "-" || isDigits(text)
		if isDigits(text) {
			words = self.words
		}
	}
	status := 0
	for _, word := range words {
		name, _, ok := signalOf(word)
		if !ok {
			status = 1
			self.fail(1, "%s: invalid signal specification", word)
			continue
		}
		if resets {
			self.quietly(self.ctx, "unset "+shellTrapName+name)
			if name == "ERR" {
				_ = self.native(self.ctx, "trap", "-", "ERR")
			}
			continue
		}
		self.assign(self.ctx, shellTrapName+name, text)
		if name == "ERR" || name == "EXIT" {
			self.watchFailures(self.ctx)
		}
	}
	return statusError(status)
}

func (self *builtinCall) showSignals() {
	for number := 1; number < len(signalNames); number++ {
		end := "\t"
		if number%5 == 0 || number == len(signalNames)-1 {
			end = "\n"
		}
		self.print("%2d) SIG%s%s", number, signalNames[number], end)
	}
}

func (self *builtinCall) kill() error {
	words, signal := self.words, "TERM"
	if len(words) == 0 {
		return self.usage()
	}
	switch first := words[0]; {
	case first == "-l" || first == "-L":
		if len(words) == 1 {
			self.showSignals()
			return nil
		}
		status := 0
		for _, word := range words[1:] {
			if number, err := strconv.Atoi(word); err == nil && 128 < number {
				word = strconv.Itoa(number - 128)
			}
			name, number, ok := signalOf(word)
			switch {
			case !ok:
				status = 1
				self.fail(1, "%s: invalid signal specification", word)
			case isDigits(word):
				self.print("%s\n", name)
			default:
				self.print("%d\n", number)
			}
		}
		return statusError(status)
	case first == "-s" || first == "-n":
		if len(words) < 2 {
			self.fail(1, "%s: option requires an argument", first)
			return self.usage()
		}
		signal, words = words[1], words[2:]
	case first == "--":
		words = words[1:]
	case 1 < len(first) && first[0] == '-':
		signal, words = first[1:], words[1:]
		if 0 < len(words) && words[0] == "--" {
			words = words[1:]
		}
	}
	name, number, ok := signalOf(signal)
	if !ok {
		return self.fail(1, "%s: invalid signal specification", signal)
	}
	if len(words) == 0 {
		return self.usage()
	}
	status := 0
	for _, word := range words {
		switch {
		case word == self.handler.Env.Get(shellPidName).String() || word == "0":
			if err := self.signal(name, number); err != nil {
				return err
			}
		case strings.HasPrefix(word, "%") || self.isJob(word):
			if err := self.native(self.ctx, "kill", "-"+strconv.Itoa(killNumber(number)), word); err != nil {
				status = 1
			}
		case isDigits(strings.TrimPrefix(word, "-")):
			status = 1
			self.fail(1, "(%s) - No such process", word)
		default:
			status = 1
			self.fail(1, "%s: arguments must be process or job IDs", word)
		}
	}
	return statusError(status)
}

// The interpreter ends a job with any signal it knows.
func killNumber(number int) int {
	switch number {
	case 0, 1, 2, 3, 6, 9, 14, 15:
		return number
	}
	return 15
}

// The shell gets a signal: its trap runs, or it ends as a program does.
func (self *builtinCall) signal(name string, number int) error {
	variable := self.handler.Env.Get(shellTrapName + name)
	switch {
	case number == 0:
		return nil
	case variable.IsSet() && number != 9 && number != 19:
		return self.runTrap(self.ctx, self.handler, name)
	case name == "CHLD" || name == "CONT" || name == "URG" || name == "WINCH" || name == "STOP" || name == "TSTP" || name == "TTIN" || name == "TTOU":
		return nil
	}
	if number != 9 && !self.inTrap.Load() {
		self.setStatus(self.ctx, 128+number)
		self.runExitTrap(self.ctx, self.handler)
	}
	self.killed.Store(int32(128 + number))
	self.quietly(self.ctx, "unset "+shellTrapName+"EXIT")
	return self.leave(self.ctx, self.handler, 128+number)
}

// Where getopts is within a word such as -ab.
type getoptsPlace struct {
	index, letter int
}

func (self *builtinCall) getopts() error {
	_, words, err := self.options("")
	if err != nil {
		return err
	}
	if len(words) < 2 {
		return self.usage()
	}
	letters, name := words[0], words[1]
	args := words[2:]
	if len(args) == 0 {
		args = self.positional()
	}
	if !isVariableName(name) {
		return self.fail(1, "`%s': not a valid identifier", name)
	}
	quiet := strings.HasPrefix(letters, ":")
	letters = strings.TrimPrefix(letters, ":")
	index, _ := strconv.Atoi(self.handler.Env.Get("OPTIND").String())
	index = max(1, index)
	self.noteLock.Lock()
	place := self.script.getopts
	self.noteLock.Unlock()
	if place.index != index {
		place = getoptsPlace{index: index}
	}
	set := func(value string, argument string, given bool) {
		self.noteLock.Lock()
		self.script.getopts = place
		self.noteLock.Unlock()
		text := fmt.Sprintf("%s=%s\nOPTIND=%d\n", name, quoteSource(value), place.index)
		if given {
			text += "OPTARG=" + quoteSource(argument)
		} else {
			text += "unset OPTARG"
		}
		self.quietly(self.ctx, text)
	}
	if len(args) < place.index || place.letter == 0 && (len(args[place.index-1]) < 2 || args[place.index-1][0] != '-' || args[place.index-1] == "--") {
		if place.index <= len(args) && args[place.index-1] == "--" {
			place.index += 1
		}
		place.letter = 0
		set("?", "", false)
		return statusError(1)
	}
	word := args[place.index-1]
	at := max(1, place.letter)
	letter, rest := word[at:at+1], word[at+1:]
	advance := func() {
		if rest == "" {
			place = getoptsPlace{index: place.index + 1}
		} else {
			place.letter = at + 1
		}
	}
	found := strings.Index(letters, letter)
	if found < 0 || letter == ":" {
		advance()
		if quiet {
			set("?", letter, true)
			return nil
		}
		if self.handler.Env.Get("OPTERR").String() != "0" {
			self.complain(self.handler.Stderr, self.script.name+": illegal option -- "+letter)
		}
		set("?", "", false)
		return nil
	}
	if !strings.HasPrefix(letters[found+1:], ":") {
		advance()
		set(letter, "", false)
		return nil
	}
	value := rest
	place = getoptsPlace{index: place.index + 1}
	if value == "" {
		if len(args) < place.index {
			if quiet {
				set(":", letter, true)
				return nil
			}
			if self.handler.Env.Get("OPTERR").String() != "0" {
				self.complain(self.handler.Stderr, self.script.name+": option requires an argument -- "+letter)
			}
			set("?", "", false)
			return nil
		}
		value = args[place.index-1]
		place.index += 1
	}
	set(letter, value, true)
	return nil
}

// The words of the shell or of the function that calls, $1 and on. Only the interpreter knows them, and tells a file it
// reads.
func (self *builtinCall) positional() []string {
	self.quietly(self.ctx, shellFieldsName+`words=("$@")`)
	return interp.HandlerCtx(self.ctx).Env.Get(shellFieldsName + "words").List
}

// The input of a builtin: standard input, or the stream that -u names.
func (self *builtinCall) input(number string) (io.Reader, error) {
	if number == "" || number == "0" {
		if self.handler.Stdin == nil {
			return nil, errBadStream
		}
		return self.realInput(self.handler.Stdin), nil
	}
	at, ok := wholeNumber(number)
	if !ok || at < 0 {
		return nil, errors.New("invalid file descriptor specification")
	}
	one := self.streams.get(at)
	if one == nil || one.reader == nil {
		return nil, errBadStream
	}
	return one.reader, nil
}

func listText(value expand.Variable) string {
	out := &strings.Builder{}
	out.WriteString("(")
	if value.Kind == expand.Associative {
		keys := []string{}
		for key := range value.Map {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			fmt.Fprintf(out, "[%s]=%s ", quoteKey(key), quoteDouble(value.Map[key]))
		}
	} else {
		for i, one := range value.List {
			index := i
			if value.Indexes != nil {
				index = value.Indexes[i]
			}
			if 0 < i {
				out.WriteString(" ")
			}
			fmt.Fprintf(out, "[%d]=%s", index, quoteDouble(one))
		}
	}
	out.WriteString(")")
	return out.String()
}

func quoteKey(key string) string {
	if strings.ContainsAny(key, " \t\n'\"\\|&;()<>!{}*[?]^$`@~#") || key == "" {
		return quoteDouble(key)
	}
	return key
}
