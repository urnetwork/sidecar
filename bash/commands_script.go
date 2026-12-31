package bash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Commands that run scripts, and those of bash's own that xargs, find -exec, env and timeout call as commands. In
// init, since a script calls commands again.
var scriptCommands = map[string]Command{}

func init() {
	scriptCommands[checkSavedName] = checkSaved
	for _, name := range []string{"bash", "sh", "dash"} {
		scriptCommands[name] = runScript
	}
	scriptCommands["echo"], scriptCommands["test"], scriptCommands["["] = echo, testProgram, testProgram
	scriptCommands["pwd"] = showFolder
}

// The program pwd, which knows a folder without the links to it.
func showFolder(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "LP", long: map[string]string{"logical": "L", "physical": "P"}})
	if parsed == nil {
		return status
	}
	if 0 < len(parsed.operands) {
		fmt.Fprintf(call.Stderr, "pwd: ignoring non-option arguments\n")
	}
	if parsed.last("L", "P") == "L" {
		return call.print("%s\n", call.Dir)
	}
	return call.print("%s\n", realName(ctx, call.Files, call.Dir))
}

// The command a word names: one of the shell's, or a script by its file.
func (self *shell) command(ctx context.Context, call *Call, name string) (Command, error) {
	if !strings.Contains(name, "/") {
		place, ok := self.onPath(ctx, call, name)
		if !ok {
			return nil, errNoCommand
		}
		name = place
	}
	if command := self.commands[commandName(name)]; command != nil && isCommandFolder(path.Dir(name)) {
		return command, nil
	}
	info, err := call.Files.Stat(ctx, call.Path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoCommand
	}
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, ErrIsDirectory
	}
	// a file has no mode that lets it run: one that begins with #! is a script
	content, err := call.scriptFile(ctx, name)
	if err != nil {
		return nil, err
	}
	first, _, _ := strings.Cut(content, "\n")
	program, ok := strings.CutPrefix(first, "#!")
	words := strings.Fields(program)
	if !ok || len(words) == 0 {
		return nil, fs.ErrPermission
	}
	byEnv := path.Base(words[0]) == "env"
	if byEnv {
		words = words[1:]
		if 0 < len(words) && words[0] == "-S" {
			words = words[1:]
		}
	}
	if len(words) == 0 {
		return nil, errNoCommand
	}
	words[0] = path.Base(words[0])
	if self.commands[words[0]] == nil && !byEnv {
		return nil, errNoInterpreter
	}
	return func(ctx context.Context, call *Call) int {
		if byEnv {
			call.Name = "env"
		}
		return call.run(ctx, append(append(words, name), call.Args...), nil)
	}, nil
}

// A script's text, held to the longest one.
func (self *Call) scriptFile(ctx context.Context, name string) (string, error) {
	file, err := self.openInput(ctx, name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	content, err := self.hold(file)
	if err == nil && self.Settings.ScriptByteCount < len(content) {
		err = errHoldLimit
	}
	return string(content), err
}

// The command prepare puts after a statement that writes to files: its words are the statement's status and the places
// of its redirections. It answers that status, or 1 where a file wasn't saved.
func checkSaved(ctx context.Context, call *Call) int {
	places := []uint{}
	for _, word := range call.Args[1:] {
		place, _ := strconv.ParseUint(word, 10, 64)
		places = append(places, uint(place))
	}
	status, _ := strconv.Atoi(call.Args[0])
	if call.script != nil {
		call.script.settleRedirections(ctx, status, places...)
	}
	if call.shell.takeUnsaved(places...) && status == 0 {
		return 1
	}
	return status
}

// Options of bash that name one of set's, each with its letter.
const invocationLetters = "abefhkmnptuvxBCEHPT"

const bashUsage = `Usage:	%s [GNU long option] [option] ...
	%s [GNU long option] [option] script-file ...
GNU long options:
	--debug
	--debugger
	--dump-po-strings
	--dump-strings
	--help
	--init-file
	--login
	--noediting
	--noprofile
	--norc
	--posix
	--pretty-print
	--rcfile
	--restricted
	--verbose
	--version
Shell options:
	-ilrsD or -c command or -O shopt_option		(invocation only)
	-abefhkmnptuvxBCEHPT or -o option
`

func runScript(ctx context.Context, call *Call) int {
	usage := func(word string) int {
		call.Fail("%s: invalid option", word)
		fmt.Fprintf(call.Stderr, bashUsage, call.Name, call.Name)
		return StatusUsage
	}
	words, options := call.Args, [][]string{}
	takesText, readsInput := false, false
	for 0 < len(words) && strings.HasPrefix(words[0], "--") && 2 < len(words[0]) {
		switch name := strings.TrimPrefix(words[0], "--"); name {
		case "norc", "noprofile", "posix", "login", "noediting", "debugger", "restricted", "protected":
		case "verbose":
			options = append(options, []string{"set", "-v"})
		case "version":
			return call.print("GNU bash, version 5.2.37(1)-release (x86_64-pc-linux-gnu)\n")
		case "help":
			return call.print(bashUsage, call.Name, call.Name)
		case "rcfile", "init-file":
			if len(words) == 1 {
				call.Fail("--%s: option requires an argument", name)
				return StatusUsage
			}
			words = words[1:]
		default:
			return usage(words[0])
		}
		words = words[1:]
	}
	for 0 < len(words) && 1 < len(words[0]) && (words[0][0] == '-' || words[0][0] == '+') {
		word := words[0]
		words = words[1:]
		if word == "--" {
			break
		}
		for i := 1; i < len(word); i++ {
			switch letter := word[i]; {
			case letter == 'c':
				takesText = true
			case letter == 's':
				readsInput = true
			case letter == 'i' || letter == 'l' || letter == 'r' || letter == 'D':
			case letter == 'o' || letter == 'O':
				if len(words) == 0 {
					call.Fail("%s: option requires an argument", word)
					return StatusUsage
				}
				name := words[0]
				words = words[1:]
				if _, ok := longOptions[name]; letter == 'o' && !ok {
					fmt.Fprintf(call.Stderr, "%s: line 0: %s: %s: invalid option name\n", call.Name, call.Name, name)
					return StatusUsage
				}
				if letter == 'O' && !slices.Contains(shoptNames, name) {
					fmt.Fprintf(call.Stderr, "%s: line 0: %s: invalid shell option name\n", call.Name, name)
					return StatusUsage
				}
				if letter == 'o' {
					options = append(options, []string{"set", word[:1] + "o", name})
				} else {
					options = append(options, []string{"shopt", map[byte]string{'-': "-s", '+': "-u"}[word[0]], name})
				}
			case strings.IndexByte(invocationLetters, letter) >= 0:
				options = append(options, []string{"set", word[:1] + string(letter)})
			default:
				return usage(word[:1] + string(letter))
			}
		}
	}
	if 0 < len(words) && words[0] == "-" {
		words = words[1:]
	}
	name := call.Name
	if takesText {
		if len(words) == 0 {
			call.Fail("-c: option requires an argument")
			return StatusUsage
		}
		text := words[0]
		words = words[1:]
		if 0 < len(words) {
			name, words = words[0], words[1:]
		}
		return call.runInner(ctx, newScript(call.shell, name, call.depth+1, true), &text, words, options)
	}
	if len(words) == 0 || readsInput {
		if call.shell.columns != nil && call.IsTerminal(0) {
			return call.Fail("this is a shell to type in already; exit leaves it")
		}
		inner := newScript(call.shell, name, call.depth+1, false)
		inner.fromInput = true
		return call.runInner(ctx, inner, nil, words, options)
	}
	name, words = words[0], words[1:]
	info, err := call.Files.Stat(ctx, call.Path(name))
	if err == nil && info.IsDir() {
		// bash is the script's name already
		fmt.Fprintf(call.Stderr, "%s: %s: Is a directory\n", name, name)
		return StatusCannotRun
	}
	text, err := call.scriptFile(ctx, name)
	if err != nil {
		call.Fail("%s: %s", name, errorText(err))
		if errors.Is(err, fs.ErrNotExist) {
			return StatusNotFound
		}
		return StatusCannotRun
	}
	if strings.IndexByte(firstLine(text), 0) >= 0 {
		fmt.Fprintf(call.Stderr, "%s: %s: cannot execute binary file\n", name, name)
		return StatusCannotRun
	}
	return call.runInner(ctx, newScript(call.shell, name, call.depth+1, false), &text, words, options)
}

// Runs a script inside this one: with its folder and exported variables, and its files and commands.
func (self *Call) runInner(ctx context.Context, inner *script, text *string, words []string, options [][]string) int {
	if self.Settings.ScriptDepth <= self.depth {
		return self.Fail("scripts run each other more than %d deep", self.Settings.ScriptDepth)
	}
	nameValues := map[string]string{}
	for _, line := range exported(self.environ) {
		key, value, _ := strings.Cut(line, "=")
		nameValues[key] = value
	}
	inner.fromCaller = inner.fromWords && self.fromCaller && (self.script == nil || !self.script.hasSourced.Load())
	level, _ := strconv.Atoi(nameValues["SHLVL"])
	if !self.last || level == 0 {
		level += 1
	}
	nameValues["SHLVL"] = strconv.Itoa(level)
	if mask, isSet := self.mask(); isSet {
		options = append([][]string{{"umask", strconv.FormatUint(uint64(mask), 8)}}, options...)
	}
	stdin := self.Stdin
	status, err := inner.run(ctx, &scriptArgs{environ: nameValues, options: options, dir: self.Dir, words: words, stdin: stdin, stdout: self.Stdout, stderr: self.Stderr}, text)
	if err != nil && ctx.Err() == nil {
		return max(status, 1)
	}
	return status
}

// Runs a text as a script of the name, inside this one.
func (self *Call) runText(ctx context.Context, name string, text string, words []string) int {
	return self.runInner(ctx, newScript(self.shell, name, self.depth+1, true), &text, words, nil)
}
