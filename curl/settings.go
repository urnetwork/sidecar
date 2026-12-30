package curl

import "time"

// What one call may use. A phone runs it too.
type Settings struct {
	// The most of one answer's body, in bytes, as it is written: what a packed one becomes counts. As much as a script may
	// write in one file.
	BodyByteCount int64
	// The most of what a call holds in memory to send, and of a file that an option names, in bytes.
	DataByteCount int64
	// The most of an answer's head, in bytes, as many as curl takes.
	HeadByteCount int
	// The longest line of a file of options, addresses or headers, in bytes.
	LineByteCount int
	// How many addresses the patterns of a call may stand for together.
	AddressCount int
	// How many transfers -Z runs at once, where --parallel-max says nothing or more.
	ParallelCount int
	// How many redirects are followed where --max-redirs says nothing, and at most, whatever it says.
	RedirectCount     int
	RedirectMostCount int
	// How long the first wait of --retry is, which doubles up to the longest.
	RetryWait     time.Duration
	RetryMostWait time.Duration
	// How many files are tried by a number after the name, with --no-clobber.
	NameCount int
	// The width that warnings are broken at, in characters, as curl does where there is no terminal.
	LineWidth int
	// How much is read and written at once, in bytes, as in curl.
	CopyByteCount int
	// The most cookies held, and the longest line of one, in bytes.
	CookieCount     int
	CookieByteCount int
	// The longest that a cookie is kept.
	CookieAge time.Duration
	// How many encodings may lie over each other in one answer.
	EncodingCount int
	// The most memory that unpacking a zstd body may take, in bytes.
	UnpackByteCount int64
}

// A desktop's limits.
func DefaultSettings() *Settings {
	return &Settings{
		BodyByteCount:     64 * 1024 * 1024,
		DataByteCount:     64 * 1024 * 1024,
		HeadByteCount:     300 * 1024,
		LineByteCount:     100 * 1024,
		AddressCount:      1000,
		ParallelCount:     16,
		RedirectCount:     50,
		RedirectMostCount: 200,
		RetryWait:         time.Second,
		RetryMostWait:     10 * time.Minute,
		NameCount:         100,
		LineWidth:         79,
		CopyByteCount:     16 * 1024,
		CookieCount:       3000,
		CookieByteCount:   5000,
		CookieAge:         400 * 24 * time.Hour,
		EncodingCount:     5,
		UnpackByteCount:   32 * 1024 * 1024,
	}
}
