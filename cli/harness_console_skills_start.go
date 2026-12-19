// Bare ur import shares the exact console picker on its controlling terminal.
package main

import "context"

func (self *urCli) chooseSkill(ctx context.Context, network string) error {
	if !self.stdinIsTerminal() || !self.stdoutIsTerminal() || self.getenv("TERM") == "dumb" {
		return errUrNoTty
	}
	tty, err := self.openTty()
	if err != nil {
		return errUrNoTty
	}
	defer tty.Close()
	owner, ok := tty.(interface {
		chooseSkill(context.Context, *urCli, string) (bool, error)
	})
	if !ok {
		return errUrNoTty
	}
	handled, err := owner.chooseSkill(ctx, self, network)
	if err != nil {
		return err
	}
	if !handled {
		return errUrNoTty
	}
	return nil
}

func (self *urCli) skillKeys(ctx context.Context, network string, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, chunks <-chan []byte) error {
	view := &urHarnessView{cli: self, person: true, network: network}
	menu, err := openUrSkillConsole(ctx, view)
	if err != nil {
		return err
	}
	return urPersonalConsoleKeys(ctx, view, menu, terminal, size, chunks)
}
