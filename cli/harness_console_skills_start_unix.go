//go:build darwin || linux

package main

import "context"

func (self *osTty) chooseSkill(ctx context.Context, cli *urCli, network string) (bool, error) {
	return withUrHarnessConsoleUnixTerminal(ctx, self.file.Name(), true, func(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, chunks <-chan []byte) error {
		return cli.skillKeys(ctx, network, terminal, size, chunks)
	})
}
