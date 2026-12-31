// Package bash runs bash scripts inside this process (DESIGN-COMPUTE §61). The language is bash's, read by
// mvdan.cc/sh. Every command is one of ours, no program is ever started, and the files are those a Files holds:
//
//	commands  the core Unix commands of this package, and those the caller adds (Args.Commands)
//	files     Args.Files alone. The interpreter's own ways to the system are each taken by a hook in run.go
//	ends      with the script, its context or a limit of Settings. Nothing goes on running after Run returns
//
// It imports nothing of sidecar's, so the root's Harness, the command line and the apps can each hold it to their own
// files, commands and checks.
//
// Run is safe for concurrent use where its Files is.
package bash

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// The exit statuses a shell gives of its own.
const (
	StatusUsage     = 2
	StatusCannotRun = 126
	StatusNotFound  = 127
	StatusLimit     = 124
	// See CrashError.
	StatusCrashed = 70
	// A command whose output has no reader any more, as one that SIGPIPE ends.
	StatusPipe = 141
)

var (
	// The script ran longer than Settings.RunTimeout.
	ErrTimeout = errors.New("the script ran out of time")
	// The script printed more than Settings.OutputByteCount.
	ErrOutputLimit = errors.New("the script printed too much")
	errNoFiles     = errors.New("bash needs files")
)

// What a script runs with.
type Args struct {
	// Nil takes DefaultSettings.
	Settings *Settings
	Files    Files
	// Where it starts, absolute.
	Dir string
	// The environment it sees, and nothing of this process's.
	Env map[string]string
	// What its messages begin with, "" for bash, and its $1 and on.
	Name  string
	Words []string
	// The script is a file's or an input's text, and not the words of a command as after bash -c.
	IsFile bool
	// Commands beside this package's. One of the same name takes the core one's place.
	Commands map[string]Command
	// Called with the name of a command there is none of. The answer is said after "command not found", "" for nothing.
	Missing func(name string) string
	// Hears what the script looks for and moves, nil for nobody.
	Watch Watch
	// Hears what we say of a command beside its own words, as which file of two isn't there, nil for nobody. Safe for
	// concurrent use.
	Say func(text string)
	// Set for an agent's session alone: a command reads a file before it writes it, as in awk … f > f, and this hears what
	// there is to say of that, a line at a time (read_first.go). Nil has bash's way, which empties the file first.
	ReadsFirst func(text string)
	// Set for an agent's session alone: its own commands replace whole numbers, and this hears each place that they left as
	// it was (whole_numbers.go), valid until the call returns. Nil has the real commands. Safe for concurrent use.
	Left func(left *LeftNumber)
	// Hears of a search of such a session that found a number also inside longer ones, nil for nobody. Safe for concurrent use.
	InNumbers func(lines *NumberLines)
	// What id, whoami and hostname answer, "" for "user" and "ur".
	User string
	Host string
	// The network interfaces that ifconfig shows, nil for none. Its error is what the script is told instead.
	Interfaces func(ctx context.Context) ([]*Interface, error)
	// The time date and touch take, and the zone they write it in. Nil for the system's.
	Now  func() time.Time
	Zone *time.Location
	// Answers that zone where Zone is nil, once, when the script first needs it: for a caller that has to ask for it. Nil,
	// and a nil answer, for the system's.
	ZoneOf func() *time.Location
	// Nil is empty.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Commands that take the place of bash's own of the same name, as help and history do where a person types.
	Builtins map[string]Command
	// How wide the person's terminal is, where the three streams are one, nil where they aren't. A terminal's input may be
	// an EchoInput.
	Columns func() int
	// Called before a crash of a command goes on, so that a terminal can be put back as it was. Nil calls nothing.
	Crashed func()
}

// Runs a script and answers its exit status. An error is a limit it met, a fault of this package or a command (*CrashError)
// or a caller's mistake, never the script's own failure, which is a status and a line on Stderr.
func Run(ctx context.Context, args *Args, text string) (int, error) {
	if args == nil || args.Files == nil {
		return StatusUsage, errNoFiles
	}
	shell := newShell(args)
	settings, stdout, stderr, name := shell.settings, orDiscard(args.Stdout), orDiscard(args.Stderr), cmp.Or(args.Name, "bash")
	if settings.ScriptByteCount < len(text) {
		fmt.Fprintf(stderr, "bash: the script is longer than %d bytes\n", settings.ScriptByteCount)
		return StatusUsage, nil
	}
	runCtx, cancel := context.WithTimeoutCause(ctx, settings.RunTimeout, ErrTimeout)
	defer cancel()
	stopCtx, stop := context.WithCancelCause(runCtx)
	defer stop(nil)
	budget := newOutputBudget(settings.OutputByteCount, func() { stop(ErrOutputLimit) })
	defer budget.end()
	script, crash, status := newScript(shell, name, 0, !args.IsFile), &runCrash{stop: stop}, 0
	script.fromCaller = !args.IsFile
	crashCtx := context.WithValue(stopCtx, runCrashKey{}, crash)
	err := Guard(crashCtx, func() (err error) {
		status, err = script.run(yielding(crashCtx), &scriptArgs{
			environ: args.Env, dir: args.Dir, words: args.Words, stdin: args.Stdin, stdout: budget.writer(stdout), stderr: budget.writer(stderr),
		}, &text)
		return err
	})
	if first := crash.first.Load(); first != nil {
		shell.sayCutOff(ctx)
		return StatusCrashed, first
	}
	if cause := context.Cause(stopCtx); cause != nil {
		shell.sayCutOff(ctx)
		return StatusLimit, cause
	}
	shell.sayUses(ctx, budget.left() == settings.OutputByteCount)
	if err != nil {
		// functions that call each other without an end
		fmt.Fprintf(stderr, "bash: %s\n", errorText(err))
		return 1, nil
	}
	if shell.takeUnsaved() && status == 0 {
		return 1, nil
	}
	return status, nil
}

func newShell(args *Args) *shell {
	made := &shell{
		settings:   args.Settings,
		files:      newDeviceFiles(args.Files, args.Watch, args.ReadsFirst),
		commands:   commandsWith(args.Commands),
		missing:    args.Missing,
		watch:      args.Watch,
		say:        args.Say,
		left:       args.Left,
		inNumbers:  args.InNumbers,
		interfaces: args.Interfaces,
		user:       cmp.Or(args.User, "user"),
		host:       cmp.Or(args.Host, "ur"),
		now:        args.Now,
		builtins:   args.Builtins,
		columns:    args.Columns,
		crashed:    args.Crashed,
		terminals:  []any{args.Stdin, args.Stdout, args.Stderr},
	}
	if made.settings == nil {
		made.settings = DefaultSettings()
	}
	if made.now == nil {
		made.now = time.Now
	}
	made.zone = sync.OnceValue(func() *time.Location {
		zone := args.Zone
		if zone == nil && args.ZoneOf != nil {
			zone = args.ZoneOf()
		}
		return cmp.Or(zone, time.Local)
	})
	made.started = made.now()
	made.pid = int(shellPids().Add(100)) - 100
	made.pathIgnored = args.Env["PATH"] != "" && !slices.ContainsFunc(strings.Split(args.Env["PATH"], ":"), isCommandFolder)
	return made
}

// The core commands with the caller's over them.
func commandsWith(added map[string]Command) map[string]Command {
	nameCommands := maps.Clone(coreCommands())
	maps.Copy(nameCommands, added)
	return nameCommands
}

func orDiscard(writer io.Writer) io.Writer {
	if writer == nil {
		return io.Discard
	}
	return writer
}
