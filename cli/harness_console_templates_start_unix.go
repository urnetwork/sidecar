//go:build darwin || linux

package main

import "context"

// Reuse console admission, stop, paste control and restoration for this
// independent session on the controlling terminal.
func (self *osTty) chooseTemplate(ctx context.Context, cli *urCli) (bool, error) {
	return withUrHarnessConsoleUnixTerminal(ctx, self.file.Name(), true, cli.templateKeys)
}
