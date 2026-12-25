// A file of the attached agent's, opened at the terminal that holds the session (§39.18). The daemon reads and writes it
// over a link of the agent's own session. The person's editor works on a private copy, as it does for any file that is
// not on this computer (§39.15).
package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The words after /open, and whether a line asks for a file at all.
func urHarnessOpens(line string) (string, bool) {
	words, opens := strings.CutPrefix(strings.TrimSpace(line), "/open")
	if !opens || words != "" && !strings.HasPrefix(words, " ") {
		return "", false
	}
	return strings.TrimSpace(words), true
}

// Shows the file's card and, at Enter, the person's editor. What went wrong is said here, and the terminal goes on.
func (self *urHarnessAttach) open(ctx context.Context, words string) error {
	if words == "" {
		self.view.notice("Use /open <path or words>")
		return nil
	}
	selection := sidecar.FileOpenArgs{Host: self.name}
	if strings.HasPrefix(words, "ur://") {
		// a repo's file is the same from every host
		selection.Host = ""
	} else {
		self.attachFiles(ctx)
	}
	editor := &urFileEditor{tty: self.tty, host: selection.Host, call: self.edit}
	err := self.aside(ctx, func() error {
		card, err := editor.selectFile(ctx, "", words)
		if err != nil {
			return err
		}
		selection.Path = card.Path
		return editor.openCard(ctx, self.view.cli.getenv, card, selection, true)
	})
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errUrHarnessRunClosed):
		return err
	case errors.Is(err, errUrFileDetach):
		// Ctrl-D leaves the terminal's session, the draft kept
		return errUrHarnessRunClosed
	case err != nil && !errors.Is(err, errUrFilePrompt):
		self.view.notice(err.Error())
	}
	return nil
}

// Holds a link of the agent's session for its files, one for the terminal's life while it stands. A host that cannot be
// reached is told by the file's own card, so no failure is told here.
func (self *urHarnessAttach) attachFiles(ctx context.Context) {
	self.filed = true
	agent := self.view.agent
	if self.files != "" {
		if _, err := self.requestOn(ctx, self.files, "attach", map[string]string{"session": agent.Run}); err == nil {
			return
		}
		self.leaveFiles(ctx)
	}
	// the agent may work in another run than when it was chosen
	if listed, err := self.request(ctx, "manage", nil); err == nil {
		for _, row := range listed.Agents {
			if row.Id.String() == agent.Agent {
				agent.Run = row.Run.String()
			}
		}
	}
	held, err := self.requestOn(ctx, "", "attach", map[string]string{"session": agent.Run})
	if err != nil {
		return
	}
	self.files = held.View
	if held.Agent != agent.Agent {
		self.leaveFiles(ctx)
	}
}

// Lets the session of the agent's files go.
func (self *urHarnessAttach) leaveFiles(ctx context.Context) {
	if self.files == "" {
		return
	}
	self.requestOn(ctx, self.files, "unmanage", nil)
	self.files = ""
}

// Does work while the terminal is another program's. The agent goes on meanwhile, and what it did is drawn once the
// terminal is back.
func (self *urHarnessAttach) aside(ctx context.Context, work func() error) error {
	held := []*sidecar.HarnessRemoteReply{}
	done, ended := make(chan struct{}), make(chan error, 1)
	go func() {
		ticker := time.NewTicker(sidecar.DefaultHarnessSettings().WorkEventInterval)
		defer ticker.Stop()
		reconnecting := self.reconnecting
		for {
			select {
			case <-done:
				ended <- nil
				return
			case <-ticker.C:
			}
			reply, err := self.request(ctx, "events", nil)
			if err != nil {
				ended <- err
				return
			}
			if reconnecting && !reply.Reconnecting && self.filed {
				// a save in the editor may wait for the host
				self.attachFiles(ctx)
			}
			// a gap may come alone, and what follows it is read by it: see show
			if len(reply.Events) != 0 || reply.Gap || reply.Reconnecting != reconnecting {
				held, reconnecting = append(held, reply), reply.Reconnecting
			}
		}
	}()
	err := work()
	close(done)
	lost := <-ended
	for _, reply := range held {
		if showErr := self.show(ctx, reply); showErr != nil {
			return errors.Join(showErr, err)
		}
	}
	if lost != nil {
		// the session itself has ended, which the next request says too
		return errors.Join(errUrHarnessRunClosed, err)
	}
	return err
}
