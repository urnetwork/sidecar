package bash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// Commands that run scripts, and those of bash's own that xargs, find -exec, env and timeout call as commands. In
// init, since a script calls commands again.
var scriptCommands = map[string]Command{}

func init() {
	scriptCommands[checkSavedName] = checkSaved
	for _, name := range []string{"bash", "sh", "dash"} {
		scriptCommands[name] = runScript
	}
	for _, name := range []string{"echo", "test", "[", "pwd"} {
		scriptCommands[name] = func(ctx context.Context, call *Call) int {
			return call.script(ctx, "bash", name+` "$@"`, call.Args)
		}
	}
}

// The command a word names: one of the shell's, or a script by its file.
func (self *shell) command(ctx context.Context, call *Call, name string) (Command, error) {
	if command := self.commands[commandName(name)]; command != nil {
		return command, nil
	}
	if !strings.Contains(name, "/") {
		return nil, errNoCommand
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
		return nil, fmt.Errorf("%s: bad interpreter: No such file or directory", words[0])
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
func checkSaved(_ context.Context, call *Call) int {
	places := []uint{}
	for _, word := range call.Args[1:] {
		place, _ := strconv.ParseUint(word, 10, 64)
		places = append(places, uint(place))
	}
	status, _ := strconv.Atoi(call.Args[0])
	if call.shell.takeUnsaved(places...) && status == 0 {
		return 1
	}
	return status
}

func runScript(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "ceuxilsnO:o:", usage: StatusUsage, inOrder: true, long: map[string]string{"norc": "", "noprofile": "", "login": "", "posix": ""}})
	if parsed == nil {
		return status
	}
	words, name, text := parsed.operands, "bash", ""
	switch {
	case parsed.has("c"):
		if len(words) == 0 {
			call.Fail("-c: option requires an argument")
			return StatusUsage
		}
		text, words = words[0], words[1:]
		if 0 < len(words) {
			name, words = words[0], words[1:]
		}
	case 0 < len(words) && !parsed.has("s"):
		name, words = words[0], words[1:]
		content, err := call.scriptFile(ctx, name)
		if err != nil {
			fmt.Fprintf(call.Stderr, "%s: %s: %s\n", call.Name, name, errorText(err))
			if errors.Is(err, fs.ErrNotExist) {
				return StatusNotFound
			}
			return StatusCannotRun
		}
		text = content
	default:
		content, err := call.scriptFile(ctx, "-")
		if err != nil {
			return call.Fail("%s", errorText(err))
		}
		text = content
	}
	sets := []string{}
	for _, given := range parsed.given {
		switch given.name {
		case "e", "u", "x", "n":
			sets = append(sets, "set -"+given.name)
		case "o":
			sets = append(sets, "set -o "+quoteName(given.value))
		case "O":
			sets = append(sets, "shopt -s "+quoteName(given.value))
		}
	}
	if 0 < len(sets) {
		// on the script's first line, so that its lines keep their numbers
		text = strings.Join(sets, "; ") + "; " + text
	}
	return call.script(ctx, name, text, words)
}

// A mistake in a script's own text, with its line first as bash says it.
func syntaxText(name string, err error) string {
	switch mistake := err.(type) {
	case syntax.ParseError:
		return fmt.Sprintf("%s: line %d: syntax error: %s", name, mistake.Pos.Line(), mistake.Text)
	case syntax.LangError:
		return fmt.Sprintf("%s: line %d: syntax error: %s", name, mistake.Pos.Line(), mistake.Feature)
	}
	return name + ": syntax error: " + err.Error()
}

// Runs a script inside this one: with its folder and exported variables, and its files and commands.
func (self *Call) script(ctx context.Context, name string, text string, words []string) int {
	if self.Settings.ScriptDepth <= self.depth {
		return self.Fail("scripts run each other more than %d deep", self.Settings.ScriptDepth)
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), name)
	if err != nil {
		fmt.Fprintln(self.Stderr, syntaxText(name, err))
		return StatusUsage
	}
	if text := prepare(file, self.Settings.FieldCount); text != "" {
		fmt.Fprintf(self.Stderr, "%s: %s\n", name, text)
		return StatusUsage
	}
	nameValues := map[string]string{}
	for _, line := range exported(self.environ) {
		key, value, _ := strings.Cut(line, "=")
		nameValues[key] = value
	}
	inner := &script{shell: self.shell, name: name, depth: self.depth + 1}
	runner, err := inner.runner(&scriptArgs{
		environ: environment{nameValues: nameValues}, dir: self.Dir, words: words, stdin: self.Stdin, stdout: self.Stdout, stderr: self.Stderr,
	})
	if err != nil {
		return self.Fail("%s", errorText(err))
	}
	err = runner.Run(ctx, file)
	if status := interp.ExitStatus(0); errors.As(err, &status) {
		return int(status)
	}
	if err != nil {
		return 1
	}
	return 0
}
