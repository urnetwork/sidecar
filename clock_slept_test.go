// A time as a process reads it once its device has slept. Go's time.Now carries a second reading, of a clock that stops
// while the device sleeps (mach_absolute_time on darwin, CLOCK_MONOTONIC on linux), and Sub, Before and After compare
// that reading wherever both times have one. So a window counted by time.Now alone leaves the sleep out. No call of
// the time package makes such a pair, so testClockSlept does, and checks what it made.

package sidecar

import (
	"testing"
	"time"
	"unsafe"
)

// The layout of time.Time (src/time/time.go): with its highest wall bit set, ext holds the monotonic reading.
type testClockTimeLayout struct {
	wall uint64
	ext  int64
	loc  *time.Location
}

// The time a process reads awake after at, a time.Now of its own, having been awake for awake of it and asleep for the
// rest: the wall clock moved by both and the process's own clock by awake alone.
func testClockSlept(t *testing.T, at time.Time, awake time.Duration, asleep time.Duration) time.Time {
	t.Helper()
	read := at.Add(awake + asleep)
	if unsafe.Sizeof(read) != unsafe.Sizeof(testClockTimeLayout{}) {
		t.Fatal("time.Time has another layout")
	}
	(*testClockTimeLayout)(unsafe.Pointer(&read)).ext -= int64(asleep)
	if read.Sub(at) != awake || read.Round(0).Sub(at.Round(0)) != awake+asleep {
		t.Fatalf("made a time %s past %s by the process's clock and %s by the wall's, not %s and %s",
			at, read.Sub(at), read.Round(0).Sub(at.Round(0)), awake, awake+asleep)
	}
	return read
}
