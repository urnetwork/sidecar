//go:build !linux

// macOS and Windows show their unlock on the computer's screen alone (unlock_terminal_linux.go is Linux's).

package main

import "context"

// Nothing to show on a terminal.
func urUnlockOnTerminal(ctx context.Context, pid int) (stop func()) {
	return func() {}
}
