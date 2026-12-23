// The live console's own bounds, and what it asks the daemon to keep between its windows.
package main

import (
	"time"

	"github.com/urnetwork/sidecar"
)

const urHarnessConsoleSessionMethod = sidecar.HarnessDaemonMethodConsoleSession

type (
	urHarnessConsoleSession       = sidecar.HarnessConsoleSession
	urHarnessConsoleSessionParams = sidecar.HarnessConsoleSessionParams
)

// Bounds the per-view keyboard work.
type urHarnessConsoleSettings struct {
	// The solitary Escape decision. A nonpositive value resolves it immediately.
	escapeTimeout time.Duration
	// A failed review cannot be displayed as zero. Space reconnect attempts while a daemon restarts.
	threadRetry time.Duration
	// How long an approval's takeover waits before it asks again for a request it could not read. Nonpositive never asks again.
	approvalRetry time.Duration
	// How often the providers' overrun questions are read again: where none is open, and while one is, so an answer
	// given on another device closes it here.
	overrunRefresh     time.Duration
	overrunOpenRefresh time.Duration
	// How long after a daemon that did not list the private inputs is asked again.
	humanRetry time.Duration
	// Maximum UTF-8 bytes per draft, including pasted text. Nonpositive disables editing.
	draftBytes int
}

// Default local limits and the terminal Escape interval.
func defaultUrHarnessConsoleSettings() urHarnessConsoleSettings {
	return urHarnessConsoleSettings{
		escapeTimeout:      40 * time.Millisecond,
		threadRetry:        5 * time.Second,
		approvalRetry:      time.Second,
		overrunRefresh:     60 * time.Second,
		overrunOpenRefresh: 5 * time.Second,
		humanRetry:         5 * time.Second,
		draftBytes:         sidecar.DefaultHarnessConsoleSettings().DraftByteCount,
	}
}
