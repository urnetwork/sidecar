package bash

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
)

// The status of a line that the person ended, as of a program that SIGINT ends.
const StatusInterrupted = 130

// A shell that a person types into, a command at a time. Each runs as a line of a script does, by the same code, and what
// it changes of the shell is there for the next: the folder, variables, functions, aliases, options and open files. Unlike
// a script's, a mistake ends only the command it is in, a command in the background goes on after its line, and the limits
// of Settings for time and output don't hold, since the person sees both and can end them.
//
// Not safe for concurrent use: one Run or Complete at a time.
type Session struct {
	script *script
	budget *outputBudget
	// Ends what runs in the background.
	stop context.CancelFunc
	// How many lines were typed, and the status of the last.
	line   uint
	status int
	left   bool
}

// Begins a shell, which ends with ctx at the latest.
func NewSession(ctx context.Context, args *Args) (*Session, error) {
	if args == nil || args.Files == nil {
		return nil, errNoFiles
	}
	script := newScript(newShell(args), cmp.Or(args.Name, "bash"), 0, false)
	script.typed, script.fromInput, script.uses = true, true, usageOfTyped()
	script.bytes = isByteLocale(args.Env)
	self := &Session{script: script, budget: newOutputBudget(math.MaxInt64, func() {})}
	background, stop := context.WithCancel(ctx)
	self.stop = stop
	stdin := args.Stdin
	if stdin != nil {
		// read only as a command asks for it: what is typed at the prompt isn't theirs
		stdin = &sharedInput{reader: stdin}
	}
	err := script.start(yielding(ctx), &scriptArgs{environ: args.Env, dir: args.Dir, words: args.Words, background: yielding(background),
		stdin: stdin, stdout: self.budget.writer(orDiscard(args.Stdout)), stderr: self.budget.writer(orDiscard(args.Stderr))})
	if err != nil {
		stop()
		return nil, err
	}
	return self, nil
}

// Whether a text is the beginning of a command that goes on in the next line: an open quote, a loop without its done, a
// here-document without its end.
func (self *Session) NeedsMore(text string) bool { return needsMore(text) }

// Runs what was typed, whole lines with their ends, and answers the status and whether the shell was left, as by exit. An
// error is ctx's cause, where that ended the command: the shell goes on, with StatusInterrupted in $?.
//
// ctx is only for the command, and is best left alone after it: a >(…) of the command may still write.
func (self *Session) Run(ctx context.Context, text string) (status int, left bool, err error) {
	script := self.script
	if script.settings.ScriptByteCount < len(text) {
		fmt.Fprintf(script.stderr, "%s: the command is longer than %d bytes\n", script.name, script.settings.ScriptByteCount)
		return self.ends(ctx, StatusUsage), false, nil
	}
	leftByteCount := self.budget.left()
	script.endedUnread.Store(false)
	end, ends := script.runText(yielding(ctx), text, self.line, &scriptEnd{status: self.status})
	self.line += uint(strings.Count(text, "\n"))
	self.left = ends && script.runner.Exited()
	if cause := context.Cause(ctx); cause != nil {
		// an exit that it was in the middle of too. Where the command was within functions and traps is over with it
		self.left = false
		script.level.Store(0)
		script.sourceCount.Store(0)
		script.exitStatus.Store(0)
		script.trapStatus.Store(0)
		script.takeUnsaved()
		return self.ends(ctx, StatusInterrupted), false, cause
	}
	script.sayUses(ctx, self.budget.left() == leftByteCount)
	switch {
	case end.err != nil:
		// functions that call each other without an end
		self.left = false
		fmt.Fprintf(script.stderr, "%s: %s\n", script.name, errorText(end.err))
		return self.ends(ctx, 1), false, nil
	case self.left && script.unset.Swap(false):
		// ${x?} and set -u end a script, and only the command that is typed
		self.left = false
		return self.ends(ctx, 1), false, nil
	case self.left && end.status == StatusPipe && script.endedUnread.Load():
		// a write to a pipe without a reader ends a script, and only the command that is typed
		self.left = false
		return self.ends(ctx, StatusPipe), false, nil
	case script.takeUnsaved() && end.status == 0:
		return self.ends(ctx, 1), false, nil
	}
	self.status = end.status
	return self.status, self.left, nil
}

// Sets $? to what the command came to.
func (self *Session) ends(ctx context.Context, status int) int {
	self.script.statusStep(context.WithoutCancel(ctx), status)
	self.status = status
	return status
}

// The folder the shell is in.
func (self *Session) Dir() string { return cleanDir(self.script.runner.Dir) }

// How many commands run, which are in the background between two lines.
func (self *Session) RunningCount() int { return int(self.script.runningCount.Load()) }

// Leaves the shell: the trap of its end runs, what is open is closed and saved, and what runs in the background ends. It
// answers the status of the whole.
func (self *Session) Close(ctx context.Context) (int, error) {
	defer self.budget.end()
	defer self.stop()
	status, err := self.script.finish(yielding(ctx), &scriptEnd{status: self.status})
	if cause := context.Cause(ctx); err != nil && cause != nil {
		return StatusInterrupted, cause
	}
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	if self.script.takeUnsaved() && status == 0 {
		status = 1
	}
	return status, err
}
