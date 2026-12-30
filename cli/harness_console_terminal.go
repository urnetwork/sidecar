// Owns terminal modes while a Harness console view is attached.

package cli

import (
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/term"
)

const (
	urConsoleEnterScreen  = "\x1b[?1049h"
	urConsoleLeaveScreen  = "\x1b[?1049l"
	urConsoleEnablePaste  = "\x1b[?2004h"
	urConsoleDisablePaste = "\x1b[?2004l"
	urConsoleResetStyle   = "\x1b[0m"
	urConsoleShowCursor   = "\x1b[?25h"
)

// Options already selected by the normal Harness command or bare dispatch.
type urHarnessConsoleArgs struct {
	// A file handoff crosses the raw-mode cleanup boundary only on success.
	file        *urHarnessConsoleFile
	instance    string
	network     string
	agentName   string
	modelName   string
	combination *urHarnessCombination
	task        string
	planFirst   bool
}

// An attached console entry with either a local terminal owner or an injected surface.
type urHarnessConsole struct {
	local   func(context.Context, io.Reader, io.Writer, urHarnessConsoleArgs) (bool, error)
	acquire func(input io.Reader, output io.Writer) *urHarnessConsoleTerminal
	run     func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs) error
}

// Tries the full-screen view only after both streams and the registered entry qualify.
func (self *urCli) tryHarnessConsole(ctx context.Context, args urHarnessConsoleArgs) (bool, error) {
	console := self.harnessConsole
	if console == nil {
		console = self.liveHarnessConsole()
	}
	if console == nil || (console.local == nil && (console.acquire == nil || console.run == nil)) ||
		!self.stdinIsTerminal() || !self.stdoutIsTerminal() {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	args.instance = self.instance
	var handled bool
	var err error
	if console.local != nil {
		handled, err = console.local(ctx, urOwnInput(self.stdin), urOwnOutput(self.stdout), args)
	} else if terminal := console.acquire(urOwnInput(self.stdin), urOwnOutput(self.stdout)); terminal != nil {
		handled, err = terminal.withSession(ctx, func(ctx context.Context, size urHarnessConsoleSize) error {
			return console.run(ctx, terminal, size, args)
		})
	}
	self.harnessConsoleRan = handled
	if !handled && err == nil {
		// Admission or cleanup can cancel the caller while declining the console.
		err = ctx.Err()
	}
	return handled || err != nil, err
}

// The dimensions of the actual terminal surface in cells.
type urHarnessConsoleSize struct {
	columns int
	rows    int
}

// An acquired surface. The display ownership is separate from the saved kernel attributes.
// For this owner the guard establishes main screen, paste off, visible cursor and default style.
type urHarnessConsoleTerminal struct {
	ownsDisplayBaseline bool
	output              io.Writer
	size                func() (urHarnessConsoleSize, error)
	saveAttributes      func() (*term.State, error)
	makeRaw             func() error
	restoreAttributes   func(*term.State) error
	resizes             <-chan struct{}
	// Stops and joins owned input and resize work without closing the terminal needed for restoration.
	stop func() error
	// Releases the handles owned by the guard once restoration is attempted.
	release func() error
}

// Adapts one guarded terminal file. The caller separately proves display ownership and owns the file.
func urHarnessConsoleFileTerminal(file *os.File, ownsDisplayBaseline bool, resizes <-chan struct{}) *urHarnessConsoleTerminal {
	if file == nil || !term.IsTerminal(int(file.Fd())) {
		return nil
	}
	fd := int(file.Fd())
	return &urHarnessConsoleTerminal{
		ownsDisplayBaseline: ownsDisplayBaseline,
		output:              file,
		size: func() (urHarnessConsoleSize, error) {
			columns, rows, err := term.GetSize(fd)
			return urHarnessConsoleSize{columns: columns, rows: rows}, err
		},
		saveAttributes: func() (*term.State, error) { return term.GetState(fd) },
		makeRaw: func() error {
			_, err := term.MakeRaw(fd)
			return err
		},
		restoreAttributes: func(state *term.State) error { return term.Restore(fd, state) },
		resizes:           resizes,
	}
}

// Writes a frame or control sequence with the active view as the sole writer.
func (self *urHarnessConsoleTerminal) write(text string) error {
	count, err := io.WriteString(self.output, text)
	if err == nil && count != len(text) {
		return io.ErrShortWrite
	}
	return err
}

// An already attempted mode owns its inverse even if the write reported a partial failure.
func (self *urHarnessConsoleTerminal) withSession(
	ctx context.Context,
	run func(context.Context, urHarnessConsoleSize) error,
) (handled bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	var saved *term.State
	var attemptedRaw, attemptedScreen, attemptedPaste bool
	defer func() {
		cancel()
		if self.stop != nil {
			err = errors.Join(err, self.stop())
		}
		if attemptedPaste {
			err = errors.Join(err, self.write(urConsoleDisablePaste))
		}
		if attemptedScreen {
			err = errors.Join(err, self.write(urConsoleResetStyle), self.write(urConsoleShowCursor), self.write(urConsoleLeaveScreen))
		}
		if attemptedRaw {
			err = errors.Join(err, self.restoreAttributes(saved))
		}
		if self.release != nil {
			err = errors.Join(err, self.release())
		}
	}()
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if !self.ownsDisplayBaseline || self.output == nil || self.size == nil ||
		self.saveAttributes == nil || self.makeRaw == nil || self.restoreAttributes == nil {
		return false, nil
	}
	size, err := self.size()
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if err != nil || size.columns <= 0 || size.rows <= 0 {
		return false, nil
	}
	saved, err = self.saveAttributes()
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if err != nil || saved == nil {
		return false, nil
	}
	attemptedRaw = true
	if err := self.makeRaw(); err != nil {
		return true, err
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	attemptedScreen = true
	if err := self.write(urConsoleEnterScreen); err != nil {
		return true, err
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	attemptedPaste = true
	if err := self.write(urConsoleEnablePaste); err != nil {
		return true, err
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	return true, run(ctx, size)
}
