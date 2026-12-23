// The bounds on searching and rewriting an attached harness's own files (DESIGN-COMPUTE §37.13; D-SCRUB-8).

package sidecar

import (
	"fmt"
	"time"
)

// How far a search for a redacted value goes, and when an accepted file may be rewritten.
type ScrubStoreSettings struct {
	// How long a redaction waits for its first look at the harnesses' files: 5 s, inside the daemon's 30 s request
	// bound beside HistorySyncTimeout's 10 s. What it does not reach is searched when the person's app or terminal
	// asks for the rest.
	DecideTimeout time.Duration
	// How long one search the person waits for goes on: 20 s, inside the same request bound. The next goes on from
	// where it stopped.
	SearchTimeout time.Duration
	// How long one try of the daemon's own at the accepted files goes on, with nobody waiting for it: 10 min, past a
	// session of some gigabytes. A file that takes all of it alone is refused for its size.
	RewriteTimeout time.Duration
	// The longest line of a transcript rewritten whole: 16 MiB, past a turn with several images. A file with a longer
	// one is named and stays.
	LineByteCount int
	// The largest file rewritten that is not read by lines: 64 MiB.
	TextByteCount int64
	// How much of a text is decoded at once: 1 MiB, since every decoded byte costs nine more.
	WindowByteCount int
	// How far two windows overlap: 64 KiB. A value whose encoded form is longer widens it.
	OverlapByteCount int
	// The most files one search takes up, newest first: 65,536. Past it a search says it is not complete.
	FileCount int
	// The most harness homes kept, by last use: 16.
	HomeCount int
	// The most sessions kept, by last use, so a file is known to be held or done with: 1,024.
	SessionCount int
	// The most accepted stores kept after they finished, for the person's list: 64.
	FinishedCount int
	// The most files of one harness a terminal asks about one by one: 12, past which one question names them all.
	QuestionCount int
	// The largest state file read whole: 4 MiB.
	StateByteCount int64
	// How long after a session's end hook its files may still be written while its process lives: 10 s.
	SettleInterval time.Duration
	// How long a file must have been left alone where ur knows no session it belongs to: 10 min.
	QuietInterval time.Duration
	// How often an accepted store that is still held is tried again, only while there is one: 15 s.
	RetryInterval time.Duration
}

// The defaults, a new instance at each call.
func DefaultScrubStoreSettings() *ScrubStoreSettings {
	return &ScrubStoreSettings{
		DecideTimeout:    5 * time.Second,
		SearchTimeout:    20 * time.Second,
		RewriteTimeout:   10 * time.Minute,
		LineByteCount:    16 * 1024 * 1024,
		TextByteCount:    64 * 1024 * 1024,
		WindowByteCount:  1024 * 1024,
		OverlapByteCount: 64 * 1024,
		FileCount:        65536,
		HomeCount:        16,
		SessionCount:     1024,
		FinishedCount:    64,
		QuestionCount:    12,
		StateByteCount:   4 * 1024 * 1024,
		SettleInterval:   10 * time.Second,
		QuietInterval:    10 * time.Minute,
		RetryInterval:    15 * time.Second,
	}
}

// Refuses settings a search or a rewrite cannot work with.
func (self *ScrubStoreSettings) validate() error {
	if self.DecideTimeout <= 0 || self.SearchTimeout <= 0 || self.RewriteTimeout <= 0 || self.RetryInterval <= 0 || self.SettleInterval < 0 || self.QuietInterval < 0 {
		return fmt.Errorf("%w: a search of a harness's files needs time", errInvalidSettings)
	}
	if self.LineByteCount <= 0 || self.TextByteCount <= 0 || self.StateByteCount <= 0 || self.OverlapByteCount <= 0 || self.WindowByteCount <= 2*self.OverlapByteCount {
		return fmt.Errorf("%w: a search of a harness's files needs room for a line and its windows", errInvalidSettings)
	}
	if self.FileCount <= 0 || self.HomeCount <= 0 || self.SessionCount <= 0 || self.FinishedCount <= 0 || self.QuestionCount < 0 {
		return fmt.Errorf("%w: a search of a harness's files needs room for one", errInvalidSettings)
	}
	return nil
}
