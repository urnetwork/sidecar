//go:build !ios_extension && !sidecar_http

package sidecar

import "time"

// ur jj (DESIGN-THIRD-PASS.md 52.4), beside the bundled git's own settings.
type JjSettings struct {
	// The largest new file a snapshot takes: 1 MiB, stock jj's snapshot.max-new-file-size. A larger one is left out and
	// named; a file already in the change may grow to GitSettings.FileByteCount.
	NewFileByteCount int64
	// How many operations undo and op restore reach: 500. The versions only older ones name go with them.
	OperationCount int
	// How many operations past OperationCount wait before the oldest are dropped together: 50.
	OperationSlackCount int
	// The largest operation read back: 16 MiB, room for tens of thousands of bookmarks.
	OperationByteCount int64
	// How long a command waits for another workspace's, asking again each interval: 10 seconds, and 20 ms. A lock this
	// old, 10 minutes, is a stopped command's and is taken over: no command holds it while it talks to evs.
	LockTimeout      time.Duration
	LockPollInterval time.Duration
	LockStaleAge     time.Duration
	// The letters or digits a change id, a commit id and an operation id are shown with, stock jj's 8 and 12, and those
	// of the change id that names a bookmark `git push -c` makes, 12.
	IdLength          int
	OperationIdLength int
	BookmarkIdLength  int
	// How often a line may stand in a text and still be matched across versions, 100, and how much longer than any run
	// of marker characters in the file a conflict's markers are, 4. Both are stock jj's: the same merges come out alike
	// at those alone.
	MatchOccurrenceCount int
	MarkerLengthStep     int
	// The most changes one answer names one by one: 10, stock jj's; the rest are a count.
	NamedCommitCount int
}

// The component's defaults, the only place one is set.
func DefaultJjSettings() *JjSettings {
	return &JjSettings{
		NewFileByteCount:     1024 * 1024,
		OperationCount:       500,
		OperationSlackCount:  50,
		OperationByteCount:   16 * 1024 * 1024,
		LockTimeout:          10 * time.Second,
		LockPollInterval:     20 * time.Millisecond,
		LockStaleAge:         10 * time.Minute,
		IdLength:             8,
		OperationIdLength:    12,
		BookmarkIdLength:     12,
		MatchOccurrenceCount: 100,
		MarkerLengthStep:     4,
		NamedCommitCount:     10,
	}
}
