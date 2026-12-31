// ur bash in a terminal, with no script: a shell to type in (DESIGN-COMPUTE §61.13). A command that is typed runs as a line
// of a script does, over the same files and with the same commands (cmd_bash_here.go), and what it changes of the shell
// stays (bash.Session).
//
//	typing    line_editor.go, which has the terminal's single keys only while a line is typed
//	running   the terminal is an ordinary one. A command reads it as its standard input, and one that has to ask the
//	          person opens it as ever (tty.go)
//	Ctrl-C    comes as a key at the prompt, where it clears the line, and as a signal while a command runs, which it ends.
//	          The process's own context ends at an interrupt, so the shell takes one that doesn't, and hears signals itself
//	ends      exit, Ctrl-D, a hang-up or a terminate. The terminal is as it was found by then
//	an agent  that opened a terminal for it has the rules for its commands here too (agentRules), and is told behind each
//
// What was typed is kept in memory, for this shell alone, since a line may hold a secret.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/urbash"
)

type urShellSettings struct {
	// How long a command may take to end after Ctrl-C before the person is told that it doesn't.
	InterruptTimeout time.Duration
	// How long a command has to end when the shell is ended from outside.
	EndTimeout time.Duration
	// The longest sleep, which Ctrl-C ends sooner.
	SleepTimeout time.Duration
	Line         *urLineSettings
}

func defaultUrShellSettings() *urShellSettings {
	return &urShellSettings{InterruptTimeout: 2 * time.Second, EndTimeout: time.Second, SleepTimeout: 365 * 24 * time.Hour, Line: defaultUrLineSettings()}
}

var (
	errUrShellInterrupted = errors.New("ended by Ctrl-C")
	errUrShellBackground  = errors.New("a command in the background can't ask you: run it without &")
)

// A signal ended the shell.
type urShellSignal struct {
	signal os.Signal
}

func (self *urShellSignal) Error() string { return self.signal.String() }

// The status that a program ends with after a signal.
func (self *urShellSignal) status() int {
	if number, ok := self.signal.(syscall.Signal); ok {
		return 128 + int(number)
	}
	return urExitFailed
}

// A shell that a person types into.
type urShell struct {
	settings *urShellSettings
	// What its commands run with: the terminal's streams, and questions that end with their command.
	cli        *urCli
	editor     *urLineEditor
	input      *urShellInput
	session    *urbash.Session
	rules      *urAgentRules
	interrupts <-chan os.Signal
	// The context of the command that runs in the foreground, or ran last.
	command   atomic.Pointer[context.Context]
	isRunning bool
}

// Takes the terminal and the signals, and has the person type until they leave.
func (self *urCli) runShell(ctx context.Context, place *urScriptPlace) int {
	if ctx.Err() != nil {
		return urExitInterrupted
	}
	tty, err := self.openTty()
	if err != nil {
		fmt.Fprintf(self.stderr, "ur bash: %s\n", err)
		return urExitFailed
	}
	defer tty.Close()
	terminal, err := openUrTtyLineTerminal(tty, self.getenv("TERM") == "dumb")
	if err != nil {
		fmt.Fprintf(self.stderr, "ur bash: %s\n", err)
		return urExitFailed
	}
	defer terminal.restore()
	interrupts, ends := make(chan os.Signal, 1), make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	signal.Notify(ends, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(ends)
	ctx, end := context.WithCancelCause(context.WithoutCancel(ctx))
	defer end(nil)
	go func() {
		select {
		case one := <-ends:
			end(&urShellSignal{signal: one})
		case <-ctx.Done():
		}
	}()
	return self.typeAt(ctx, place, terminal, interrupts, defaultUrShellSettings())
}

// Runs the shell at a terminal, and answers the status that it was left with. ctx is what ends it from outside.
func (self *urCli) typeAt(ctx context.Context, place *urScriptPlace, terminal urLineTerminal, interrupts <-chan os.Signal, settings *urShellSettings) int {
	shell := &urShell{settings: settings, interrupts: interrupts, editor: newUrLineEditor(terminal, settings.Line, interrupts)}
	cli := *self
	shell.cli = &cli
	shell.input = &urShellInput{shell: shell, terminal: terminal, own: self.stdin}
	cli.stdin = shell.input
	cli.stdout, cli.stderr = &urShellOutput{editor: shell.editor, own: self.stdout}, &urShellOutput{editor: shell.editor, own: self.stderr}
	cli.openTty = func() (urTty, error) { return shell.openTty(self.openTty) }
	script, args := cli.scriptArgs(ctx, place)
	script.typed = true
	args.BashSettings.SleepTimeout = settings.SleepTimeout
	args.Columns = func() int {
		columns, _ := shell.editor.columns()
		return columns
	}
	args.Builtins = map[string]bash.Command{"help": shell.help, "history": shell.history}
	args.Commands["clear"] = shell.clear
	shell.rules = cli.agentRules(ctx, place, script, args)
	if console, ok := terminal.(interface{ restore() }); ok {
		args.Crashed = console.restore
	}
	session, err := urbash.NewSession(ctx, args)
	if err != nil {
		fmt.Fprintf(self.stderr, "ur bash: %s\n", err)
		return urExitFailed
	}
	shell.session = session
	shell.editor.complete = shell.complete
	fmt.Fprintln(cli.stdout, urShellIntro())
	status := shell.typeAll(ctx)
	script.noteMissing(context.WithoutCancel(ctx))
	return status
}

// Reads and runs commands until the shell is left, and answers its status.
func (self *urShell) typeAll(ctx context.Context) int {
	for {
		text, left, err := self.readCommand(ctx)
		if err != nil {
			return self.endedBy(err)
		}
		if left {
			break
		}
		if text == "" {
			continue
		}
		left, err = self.run(ctx, text)
		if err != nil {
			return self.endedBy(err)
		}
		if left {
			break
		}
	}
	if 0 < self.session.RunningCount() {
		fmt.Fprintln(self.cli.stderr, "bash: what still ran in the background ends with the shell")
	}
	return self.close(ctx)
}

// Runs the trap of the shell's end, which Ctrl-C ends too, and answers the shell's status.
func (self *urShell) close(ctx context.Context) int {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go func() {
		select {
		case <-self.interrupts:
			stop(errUrShellInterrupted)
		case <-ctx.Done():
		}
	}()
	status, _ := self.session.Close(ctx)
	self.rules.ends()
	return status
}

func (self *urShell) endedBy(err error) int {
	if ended := (*urShellSignal)(nil); errors.As(err, &ended) {
		if !self.isRunning {
			ctx, cancel := context.WithTimeout(context.Background(), self.settings.EndTimeout)
			defer cancel()
			self.close(ctx)
		}
		return ended.status()
	}
	if err == errUrShellInterrupted {
		// a command that doesn't end, which the process does
		return urExitInterrupted
	}
	fmt.Fprintf(self.cli.stderr, "ur bash: %s\n", err)
	return urExitFailed
}

// Reads a whole command, which may take several lines, "" for none. left says that the person leaves.
func (self *urShell) readCommand(ctx context.Context) (text string, left bool, err error) {
	prompt := self.prompt()
	for {
		line, outcome, err := self.editor.readLine(ctx, prompt)
		switch {
		case err != nil:
			return "", false, err
		case outcome == urLineCleared:
			return "", false, nil
		case outcome == urLineLeft && text == "":
			return "", true, nil
		}
		text += line + "\n"
		if outcome == urLineTyped && self.session.NeedsMore(text) {
			prompt = "> "
			continue
		}
		self.editor.remember(strings.TrimSuffix(text, "\n"))
		return text, false, nil
	}
}

// The folder, and that changes wait for sync.
func (self *urShell) prompt() string {
	folder := urSearchSafe(self.session.Dir())
	columns, _ := self.editor.columns()
	if room := max(8, columns/2); room < urHarnessConsoleColumns(folder) {
		// its end says more than its start
		letters := []rune(folder)
		for 0 < len(letters) && room <= urHarnessConsoleColumns(string(letters)) {
			letters = letters[1:]
		}
		folder = "…" + string(letters)
	}
	if count, isOpen := self.session.Buffered(); isOpen {
		folder += fmt.Sprintf(" [%d for sync]", count)
	}
	return folder + " $ "
}

// Runs one command, which Ctrl-C ends. An error is why the shell ends with it.
func (self *urShell) run(ctx context.Context, text string) (left bool, err error) {
	if strings.Contains(text, urStandInMark) {
		fmt.Fprintln(self.cli.stderr, "ur bash: a value that only you type goes to an enclave; use ur bash --enclave")
		return false, nil
	}
	select {
	case <-self.interrupts:
		// one that came too late for the last command
	default:
	}
	// not ended with the command, whose >(...) may still write
	command, stop := context.WithCancelCause(ctx)
	self.command.Store(&command)
	type ending struct {
		left bool
		err  error
	}
	endings := make(chan ending, 1)
	self.isRunning = true
	go func() {
		self.rules.begins(text)
		_, left, err := self.session.Run(command, stop, text)
		self.rules.ends()
		endings <- ending{left: left, err: err}
	}()
	var patience <-chan time.Time
	isStuck := false
	for {
		select {
		case end := <-endings:
			self.isRunning = false
			if self.input.giveBack(); end.err == errUrShellInterrupted {
				// Ctrl-C is for what was typed before it too
				self.editor.presses = nil
			}
			if ctx.Err() != nil {
				return false, context.Cause(ctx)
			}
			if end.err != nil && end.err != errUrShellInterrupted {
				fmt.Fprintf(self.cli.stderr, "ur bash: %s\n", end.err)
			}
			return end.left, nil
		case <-self.interrupts:
			// the terminal has shown ^C
			self.editor.nextLine()
			if isStuck {
				return false, errUrShellInterrupted
			}
			stop(errUrShellInterrupted)
			if patience == nil {
				patience = time.After(self.settings.InterruptTimeout)
			}
		case <-patience:
			isStuck = true
			fmt.Fprintln(self.cli.stderr, "ur bash: the command doesn't end. Ctrl-C again leaves the shell, and it with it")
		case <-ctx.Done():
			select {
			case <-endings:
				self.isRunning = false
			case <-time.After(self.settings.EndTimeout):
			}
			return false, context.Cause(ctx)
		}
	}
}

// Opens the terminal for a question of a command, which ends with the command and is asked by none in the background.
func (self *urShell) openTty(open func() (urTty, error)) (urTty, error) {
	if self.editor.isPrompting() {
		return nil, errUrShellBackground
	}
	tty, err := open()
	if err != nil {
		return nil, err
	}
	command := self.command.Load()
	urTtyWaits(tty, func(input int) error {
		for {
			if self.editor.isPrompting() {
				return errUrShellBackground
			}
			if command != nil && (*command).Err() != nil {
				return context.Cause(*command)
			}
			if ready, err := urFileInputReady(input, self.settings.Line.LookInterval); err != nil || ready {
				return err
			}
		}
	})
	return tty, nil
}

func (self *urShell) complete(ctx context.Context, before string) *bash.Completion {
	return self.session.Complete(ctx, before, urShellWords)
}

func (self *urShell) history(_ context.Context, call *bash.Call) int {
	if len(call.Args) == 1 && call.Args[0] == "-c" {
		self.editor.history = nil
		return urExitOk
	}
	if 0 < len(call.Args) {
		return call.Fail("history shows what was typed here, and history -c forgets it")
	}
	for i, command := range self.editor.history {
		fmt.Fprintf(call.Stdout, "%5d  %s\n", i+1, command)
	}
	return urExitOk
}

func (self *urShell) clear(_ context.Context, call *bash.Call) int {
	io.WriteString(call.Stdout, "\x1b[H\x1b[2J")
	return urExitOk
}

// The terminal as the standard input of the shell's commands.
type urShellInput struct {
	shell    *urShell
	terminal urLineTerminal
	// The process's own standard input, for a command that takes the whole terminal (urOwnInput).
	own io.Reader
	// The reads are to end: see SetReadDeadline.
	isEnded atomic.Bool

	stateLock sync.Mutex
	// What was typed ahead of a command, which it reads line by line as from the terminal.
	left []byte
}

func (self *urShellInput) Read(data []byte) (int, error) {
	for {
		switch {
		case self.isEnded.Load():
			return 0, os.ErrDeadlineExceeded
		case self.shell.editor.isPrompting():
			// what is typed at the prompt isn't a background command's
			return 0, io.EOF
		}
		if count := self.takeLeft(data); 0 < count {
			return count, nil
		}
		if count, err := self.terminal.read(data, self.shell.settings.Line.LookInterval); 0 < count || err != nil {
			return count, err
		}
	}
}

func (self *urShellInput) takeLeft(data []byte) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.left) == 0 {
		self.left = self.shell.editor.typedAhead()
	}
	line, _, _ := bytes.Cut(self.left, []byte("\n"))
	count := copy(data, self.left[:min(len(line)+1, len(self.left))])
	self.left = self.left[count:]
	return count
}

// Gives the prompt what was typed ahead and no command read.
func (self *urShellInput) giveBack() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.shell.editor.presses = append(self.shell.editor.keys.take(self.left), self.shell.editor.presses...)
	self.left = nil
}

// Ends the reads for a time that is over, and lets them go on for none.
func (self *urShellInput) SetReadDeadline(at time.Time) error {
	self.isEnded.Store(!at.IsZero())
	return nil
}

func (self *urShellInput) SetEcho(on bool) error {
	if terminal, ok := self.terminal.(interface{ setEcho(on bool) error }); ok {
		return terminal.setEcho(on)
	}
	return nil
}

// The terminal as the standard output or error of the shell's commands.
type urShellOutput struct {
	editor *urLineEditor
	own    io.Writer
}

func (self *urShellOutput) Write(data []byte) (int, error) { return self.editor.print(self.own, data) }

// The process's own streams where ur bash's shell has put others in their place, for what takes the whole terminal: the
// console, and a program that ur starts.
func urOwnInput(input io.Reader) io.Reader {
	if held, ok := input.(*urShellInput); ok {
		return held.own
	}
	return input
}

func urOwnOutput(output io.Writer) io.Writer {
	if held, ok := output.(*urShellOutput); ok {
		return held.own
	}
	return output
}
