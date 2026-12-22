// A checklist on the controlling terminal, shared by setup and removal.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// The caller owns the row labels. Changes here remain in memory until a separate preview and approval.
type urHarnessChoice struct {
	binary, label string
	section       string
	checked       bool
}

// One display lifetime. A cancelled checklist never supplies its defaults as an answer.
type urInstallChecklist struct {
	title, notes string
	rows         []urHarnessChoice
	index        int
	cancelled    bool
}

// Show one row per harness. Only the plain version numbers them for line input.
func (self *urInstallChecklist) draw(plain bool) string {
	var out strings.Builder
	fmt.Fprintln(&out, self.title)
	for i, row := range self.rows {
		if row.section != "" {
			fmt.Fprintln(&out, row.section)
		}
		lead := "  "
		if plain {
			lead = fmt.Sprintf("%d ", i+1)
		} else if i == self.index {
			lead = "> "
		}
		mark := " "
		if row.checked {
			mark = "x"
		}
		fmt.Fprintf(&out, "%s[%s] %s\n", lead, mark, row.label)
	}
	out.WriteString(self.notes)
	if plain {
		out.WriteString("Enter for checked rows, row numbers to select, or 0 for none: ")
	} else {
		out.WriteString("↑↓ move · Space check · Enter go on · Esc cancel")
	}
	return out.String()
}

// A plain answer replaces the selection. Empty accepts the defaults, zero and escape leave without writing.
func (self *urInstallChecklist) plain(tty urTty) error {
	if _, err := io.WriteString(tty, self.draw(true)); err != nil {
		return err
	}
	line, err := tty.readLine()
	if err != nil {
		return err
	}
	switch strings.TrimSpace(line) {
	case "":
		return nil
	case "0", "\x1b":
		self.cancelled = true
		return nil
	case "\x03":
		return &urExitError{code: 130, err: context.Canceled}
	}
	for i := range self.rows {
		self.rows[i].checked = false
	}
	for _, word := range strings.Fields(line) {
		n, err := strconv.Atoi(word)
		if err != nil || n < 1 || n > len(self.rows) {
			return errors.New("choose the printed row numbers, or 0 for none")
		}
		self.rows[n-1].checked = true
	}
	return nil
}

// Reuse the console guard for raw mode, resize notification, paste filtering and restoration on every exit.
func (self *urInstallChecklist) keys(ctx context.Context, terminal *urHarnessConsoleTerminal, chunks <-chan []byte, settings *urInstallSettings) error {
	decoder := newUrHarnessConsoleDecoder(0)
	defer decoder.close()
	done := false
	var result error
	receive := func(event *urHarnessConsoleInputEvent) {
		if done {
			return
		}
		switch event.key {
		case urHarnessKeyUp:
			self.index = max(0, self.index-1)
		case urHarnessKeyDown:
			self.index = min(len(self.rows)-1, self.index+1)
		case urHarnessKeyText:
			if event.text == " " {
				self.rows[self.index].checked = !self.rows[self.index].checked
			}
		case urHarnessKeyEscape, urHarnessKeyDetach:
			self.cancelled = true
			done = true
		case urHarnessKeyClear:
			result = &urExitError{code: 130, err: context.Canceled}
			done = true
		case urHarnessKeyEnter:
			done = true
		}
	}
	var timeout <-chan time.Time
	resizes := terminal.resizes
	for !done {
		if timeout == nil {
			if err := terminal.write("\x1b[H\x1b[2J" + strings.ReplaceAll(self.draw(false), "\n", "\r\n")); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return &urExitError{code: 130, err: ctx.Err()}
		case _, ok := <-resizes:
			if !ok {
				resizes = nil
			}
		case <-timeout:
			decoder.expireEscape(decoder.escape, receive)
			timeout = nil
		case data, ok := <-chunks:
			if !ok {
				return io.ErrUnexpectedEOF
			}
			decoder.feed(data, receive)
			timeout = nil
			if decoder.escape != nil {
				timeout = time.After(settings.escapeDelay)
			}
		}
	}
	return result
}

// Without a controlling terminal, name each command and refuse to choose for the caller.
func (self *urInstallChecklist) pick(ctx context.Context, cli *urCli, command string, all bool) ([]string, error) {
	if all {
		cli.printf("%s", self.notes)
	} else {
		tty, err := cli.openTty()
		if err != nil {
			for _, row := range self.rows {
				cli.printf("%s: ur %s %s\n", row.binary, command, row.binary)
			}
			cli.printf("%s", self.notes)
			return nil, errors.New("No terminal for the checklist: name the harnesses, or use --all --yes.")
		}
		defer tty.Close()
		handled := false
		if cli.getenv("TERM") != "dumb" {
			if raw, ok := tty.(interface {
				checklist(context.Context, *urInstallChecklist, *urInstallSettings) (bool, error)
			}); ok {
				handled, err = raw.checklist(ctx, self, cli.installSettings)
				if err != nil {
					return nil, err
				}
			}
		}
		if !handled {
			if err := self.plain(tty); err != nil {
				return nil, err
			}
		}
	}
	var names []string
	for _, row := range self.rows {
		if row.checked && !self.cancelled {
			names = append(names, row.binary)
		}
	}
	return names, nil
}
