// The bare program picker owns the controlling terminal without opening a
// Harness session. All model, transcript and prompt paths remain detached.
package main

import (
	"context"
	"io"
	"time"
)

// A redirected command cannot turn a pasted or piped line into approval.
// The named command still works for explicit previews on those platforms.
func (self *urCli) chooseProgramTemplate(ctx context.Context) error {
	if !self.stdinIsTerminal() || !self.stdoutIsTerminal() || self.getenv("TERM") == "dumb" {
		return errUrNoTty
	}
	tty, err := self.openTty()
	if err != nil {
		return errUrNoTty
	}
	defer tty.Close()
	owner, ok := tty.(interface {
		chooseTemplate(context.Context, *urCli) (bool, error)
	})
	if !ok {
		return errUrNoTty
	}
	handled, err := owner.chooseTemplate(ctx, self)
	if err != nil {
		return err
	}
	if !handled {
		return errUrNoTty
	}
	return nil
}

// The same typed gestures and preview as /templates. The decoder is private
// to this picker, so a paste cannot spill into the next screen. Losing the
// terminal, a partial draw or cancellation releases it without an install.
func (self *urCli) templateKeys(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, chunks <-chan []byte) error {
	view := &urHarnessView{cli: self, person: true}
	menu, err := openUrTemplateConsole(view, "")
	if err != nil {
		return err
	}
	return urPersonalConsoleKeys(ctx, view, menu, terminal, size, chunks)
}

// Both terminal pickers require the same isolation from model input.
type urPersonalConsole interface {
	receive(context.Context, *urHarnessView, *urHarnessConsoleInputEvent) bool
	layout(urHarnessConsoleSize) urHarnessConsoleLayout
}

func urPersonalConsoleKeys(ctx context.Context, view *urHarnessView, menu urPersonalConsole, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, chunks <-chan []byte) error {
	var err error
	decoder := newUrHarnessConsoleDecoder(0)
	defer decoder.close()
	var result error
	receive := func(event *urHarnessConsoleInputEvent) {
		if decoder.lifetime.closed {
			return
		}
		if event.key == urHarnessKeyClear {
			result = &urExitError{code: 130, err: context.Canceled}
		}
		if !menu.receive(ctx, view, event) {
			decoder.close()
		}
	}
	resizes := terminal.resizes
	var escape <-chan time.Time
	var decision *urHarnessConsoleEscapeDecision
	for !decoder.lifetime.closed {
		if err := ctx.Err(); err != nil {
			return err
		}
		if size.columns > 0 && size.rows > 0 {
			if err := terminal.write(menu.layout(size).screen()); err != nil {
				return err
			}
		} else {
			menu.layout(urHarnessConsoleSize{})
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-resizes:
			if !ok {
				resizes = nil
				continue
			}
			size, err = terminal.size()
			if err != nil {
				return err
			}
		case chunk, ok := <-chunks:
			if !ok {
				return io.ErrUnexpectedEOF
			}
			decoder.feed(chunk, receive)
			if decoder.escape != decision {
				decision = decoder.escape
				escape = nil
				if decision != nil {
					escape = time.After(defaultUrHarnessConsoleSettings().escapeTimeout)
				}
			}
		case <-escape:
			decoder.expireEscape(decision, receive)
			decision = nil
			escape = nil
		}
	}
	return result
}
