//go:build darwin || linux

// Only the controlling terminal receives raw keys. A terminal without this capability takes a numbered answer.
package main

import "context"

// Open dedicated terminal handles so stopping the resize and input readers cannot close the prompt.
func (self *osTty) checklist(ctx context.Context, list *urInstallChecklist, settings *urInstallSettings) (bool, error) {
	return withUrHarnessConsoleUnixTerminal(ctx, self.file.Name(), true, func(ctx context.Context, terminal *urHarnessConsoleTerminal, _ urHarnessConsoleSize, chunks <-chan []byte) error {
		return list.keys(ctx, terminal, chunks, settings)
	})
}
