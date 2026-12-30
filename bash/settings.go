package bash

import "time"

// The limits of a script. DefaultSettings gives a desktop's; a phone and a page pass smaller ones.
type Settings struct {
	// How long a script may run. A person's own terminal can give more.
	RunTimeout time.Duration
	// The longest script, in bytes.
	ScriptByteCount int
	// The most words that a range such as {1..9} may stand for.
	FieldCount int
	// What a script may print, standard output and error together, in bytes. A loop that prints for ever ends here.
	OutputByteCount int64
	// The most a command holds in memory at once, in bytes: what sort, tac or a pattern space needs whole. A command that
	// needs more says so and fails.
	HoldByteCount int64
	// The longest line a command that works by lines takes, in bytes.
	LineByteCount int
	// What files held in memory may hold together, in bytes.
	MemoryFileByteCount int64
	// The most links followed in one name, as many as Linux follows.
	LinkCount int
	// How many scripts may run inside each other.
	ScriptDepth int
	// The number that process substitutions count down from, above those a script's redirections take.
	SubstitutionNumber int
	// How many names mktemp draws before it gives up.
	NameAttemptCount int
	// How many bytes of words xargs gives one command.
	ArgumentByteCount int
	// How far diff looks for the shortest difference, in changed lines. Past it, a longer one does.
	DifferenceCost int
	// The most that one packed file may become, in bytes.
	UnpackByteCount int64
	// The most steps that a regular expression may become, its repeats written out.
	PatternStepCount int
	// How long a match may search where nothing else ends it, in steps.
	PatternTryCount int
	// The most digits of a number that bc reckons with. An operation on a longer one couldn't be stopped in time.
	DigitCount int
	// The most lines a command makes up itself, as shuf -i does.
	LineCount int
	// How deep a command walks below a folder it is given.
	WalkDepth int
	// The copy buffer of commands that pass bytes through.
	CopyByteCount int
	// How often tail -f looks whether a file has grown, but where its -s says.
	FollowInterval time.Duration
	// The longest sleep. A longer one ends there, as its script would.
	SleepTimeout time.Duration
}

// A desktop's limits.
func DefaultSettings() *Settings {
	return &Settings{
		NameAttemptCount:    100,
		PatternStepCount:    256 * 1024,
		PatternTryCount:     64 * 1024 * 1024,
		DigitCount:          1024 * 1024,
		LineCount:           10 * 1000 * 1000,
		UnpackByteCount:     1024 * 1024 * 1024,
		DifferenceCost:      4 * 1024,
		ArgumentByteCount:   128 * 1024,
		RunTimeout:          60 * time.Second,
		ScriptByteCount:     1024 * 1024,
		FieldCount:          1024 * 1024,
		OutputByteCount:     16 * 1024 * 1024,
		HoldByteCount:       64 * 1024 * 1024,
		LineByteCount:       16 * 1024 * 1024,
		MemoryFileByteCount: 64 * 1024 * 1024,
		LinkCount:           40,
		ScriptDepth:         32,
		SubstitutionNumber:  63,
		WalkDepth:           256,
		CopyByteCount:       64 * 1024,
		FollowInterval:      time.Second,
		SleepTimeout:        60 * time.Second,
	}
}
