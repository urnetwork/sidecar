package calc

import "time"

// What one call may use. A phone runs it too.
type Settings struct {
	// The longest expression, in bytes, and how many brackets stand in each other.
	TextByteCount int
	Depth         int
	// The most digits of an exact number. A larger one is Excel's #NUM!.
	DigitCount int
	// How many digits are reckoned with where a result can't be exact, and how many of them are shown.
	WorkDigitCount  int
	ShownDigitCount int
	// The most of all files together, and of their rows.
	TableByteCount int
	RowCount       int
	// How many cells, columns or rows an answer names before it only counts them, and how much of a text it shows.
	NamedCount    int
	TextRuneCount int
	Timeout       time.Duration
}

func DefaultSettings() *Settings {
	return &Settings{
		TextByteCount:   256 * 1024,
		Depth:           100,
		DigitCount:      1000,
		WorkDigitCount:  50,
		ShownDigitCount: 15,
		TableByteCount:  32 * 1024 * 1024,
		RowCount:        500 * 1000,
		NamedCount:      5,
		TextRuneCount:   40,
		Timeout:         20 * time.Second,
	}
}
